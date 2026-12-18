// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The SOCKS4/4a/5 connection state machine: version detection, SOCKS5
//! method negotiation with RFC 1929 authentication, request parsing, and
//! dispatch into the CONNECT ([`crate::connect`]), BIND ([`crate::bind`]),
//! and UDP ASSOCIATE ([`crate::udp_associate`]) commands.

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use hopf_core::{ConnHandle, Endpoint, ProtocolHandler, Runtime};
use hopf_dns::DnsResolver;

use crate::auth::SocksAuthenticator;
use crate::bind::{self, BindOutcome, BindShared, DEFAULT_BIND_ACCEPT_TIMEOUT};
use crate::connect::{self, ConnectOutcome, ConnectShared, DEFAULT_RELAY_IDLE_TIMEOUT};
use crate::metrics::SocksServerMetrics;
use crate::policy::SocksPolicy;
use crate::relay::RelayActivity;
use crate::udp_associate::{self, UdpAssociateOutcome, UdpAssociateShared, DEFAULT_UDP_IDLE_TIMEOUT};
use crate::wire::{self, ParseResult, Socks4Reply, Socks5Reply, SocksAddress, SocksCommand};

const ZERO_ADDR: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0);

/// How long a client has to complete the handshake (version detection
/// through a fully parsed request) before the connection is force-closed.
/// Established relays, BIND accept-waits, and UDP associations each have
/// their own separate timeout — this covers the one phase that otherwise
/// had none: a client that opens a connection and then sends nothing (or
/// drips bytes forever) would sit there indefinitely.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// No cap on concurrent relays/associations by default.
pub const DEFAULT_MAX_RELAYS: usize = 0;

/// Which reply framing a pending outcome should be delivered with —
/// tracked separately from [`Phase`] so the SOCKS4-vs-5 distinction isn't
/// lost while awaiting an asynchronous DNS/dial/accept result.
#[derive(Clone, Copy)]
enum ReplyKind {
    Socks4,
    Socks5,
}

enum Phase {
    VersionDetect,
    Socks5Greeting,
    Socks5Auth,
    Socks5Request,
    Socks4Request,
    AwaitingUpstream(Arc<ConnectShared>, ReplyKind),
    AwaitingBindPeer(Arc<BindShared>, ReplyKind),
    AwaitingUdpAssociate(Arc<UdpAssociateShared>),
    Relay(ConnHandle, Arc<RelayActivity>),
    /// A UDP association is live; this TCP connection carries no further
    /// protocol traffic of its own (RFC 1928 §7 ties the association's
    /// lifetime to it, nothing else) — any bytes that arrive are ignored.
    UdpAssociated(Arc<UdpAssociateShared>),
}

/// Builds a `SocksConnectionHandler` for each accepted connection.
///
/// Needs a [`Runtime`] (to dial CONNECT targets and open BIND listeners)
/// and a [`DnsResolver`] (to resolve hostnames) — construct these once at
/// application setup and share them, the same way `hopf-masque`'s
/// CONNECT-UDP support does. `policy` has no permissive default anywhere
/// in this crate — pass one that actually decides which targets/peers to
/// allow.
pub struct SocksConnectionHandlerFactory {
    dns: Arc<DnsResolver>,
    runtime: Arc<Runtime>,
    policy: Arc<dyn SocksPolicy>,
    authenticator: Option<Arc<dyn SocksAuthenticator>>,
    metrics: Arc<SocksServerMetrics>,
    idle_timeout: Duration,
    bind_accept_timeout: Duration,
    udp_idle_timeout: Duration,
    handshake_timeout: Duration,
    max_relays: usize,
}

impl SocksConnectionHandlerFactory {
    /// Create a factory with no authentication (SOCKS5 offers no-auth
    /// only; SOCKS4/4a requests are accepted as-is).
    pub fn new(dns: Arc<DnsResolver>, runtime: Arc<Runtime>, policy: Arc<dyn SocksPolicy>) -> Self {
        Self {
            dns,
            runtime,
            policy,
            authenticator: None,
            metrics: SocksServerMetrics::shared(),
            idle_timeout: DEFAULT_RELAY_IDLE_TIMEOUT,
            bind_accept_timeout: DEFAULT_BIND_ACCEPT_TIMEOUT,
            udp_idle_timeout: DEFAULT_UDP_IDLE_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_relays: DEFAULT_MAX_RELAYS,
        }
    }

    /// Require RFC 1929 username/password authentication. SOCKS5 will no
    /// longer offer no-auth even if the client asks for it, and SOCKS4/4a
    /// requests (which carry no credential field) are rejected outright.
    pub fn with_authenticator(mut self, authenticator: Arc<dyn SocksAuthenticator>) -> Self {
        self.authenticator = Some(authenticator);
        self
    }

    /// Override [`crate::connect::DEFAULT_RELAY_IDLE_TIMEOUT`].
    pub fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    /// Override [`crate::bind::DEFAULT_BIND_ACCEPT_TIMEOUT`].
    pub fn with_bind_accept_timeout(mut self, bind_accept_timeout: Duration) -> Self {
        self.bind_accept_timeout = bind_accept_timeout;
        self
    }

    /// Override [`crate::udp_associate::DEFAULT_UDP_IDLE_TIMEOUT`].
    pub fn with_udp_idle_timeout(mut self, udp_idle_timeout: Duration) -> Self {
        self.udp_idle_timeout = udp_idle_timeout;
        self
    }

    /// Override [`DEFAULT_HANDSHAKE_TIMEOUT`].
    pub fn with_handshake_timeout(mut self, handshake_timeout: Duration) -> Self {
        self.handshake_timeout = handshake_timeout;
        self
    }

    /// Cap concurrent relays and UDP associations combined; `0` (the
    /// default) means unlimited. Checked when a CONNECT/BIND/UDP
    /// ASSOCIATE request is received, against the count of currently
    /// *established* sessions — a burst of simultaneous new requests can
    /// briefly start more setups than this cap in flight before some of
    /// them are rejected, since a request only counts once it succeeds,
    /// not while its dial/accept/socket-open is still pending.
    pub fn with_max_relays(mut self, max_relays: usize) -> Self {
        self.max_relays = max_relays;
        self
    }

    /// Shared metrics handle, for exposing counters to the application.
    pub fn metrics(&self) -> Arc<SocksServerMetrics> {
        Arc::clone(&self.metrics)
    }

    /// Build a handler for one accepted connection.
    pub fn create_handler(&self) -> Box<dyn ProtocolHandler> {
        Box::new(SocksConnectionHandler {
            phase: Phase::VersionDetect,
            dns: Arc::clone(&self.dns),
            runtime: Arc::clone(&self.runtime),
            policy: Arc::clone(&self.policy),
            authenticator: self.authenticator.clone(),
            metrics: Arc::clone(&self.metrics),
            idle_timeout: self.idle_timeout,
            bind_accept_timeout: self.bind_accept_timeout,
            udp_idle_timeout: self.udp_idle_timeout,
            handshake_timeout: self.handshake_timeout,
            max_relays: self.max_relays,
            handshake_done: Arc::new(AtomicBool::new(false)),
        })
    }
}

struct SocksConnectionHandler {
    phase: Phase,
    dns: Arc<DnsResolver>,
    runtime: Arc<Runtime>,
    policy: Arc<dyn SocksPolicy>,
    authenticator: Option<Arc<dyn SocksAuthenticator>>,
    metrics: Arc<SocksServerMetrics>,
    idle_timeout: Duration,
    bind_accept_timeout: Duration,
    udp_idle_timeout: Duration,
    handshake_timeout: Duration,
    max_relays: usize,
    /// Set once the handshake completes (a full CONNECT/BIND/UDP
    /// ASSOCIATE request has been parsed and dispatched) — checked by the
    /// one-shot timer armed in `connected()` to decide whether a client
    /// that's gone quiet needs to be force-closed.
    handshake_done: Arc<AtomicBool>,
}

impl SocksConnectionHandler {
    fn mark_handshake_done(&self) {
        self.handshake_done.store(true, Ordering::Release);
    }

    /// Whether a new relay/association may start, given `max_relays`
    /// (`0` = unlimited) and the count of currently established sessions.
    fn has_relay_capacity(&self) -> bool {
        if self.max_relays == 0 {
            return true;
        }
        let active = self.metrics.active_relays.load(Ordering::Relaxed)
            + self.metrics.active_udp_associations.load(Ordering::Relaxed);
        (active as usize) < self.max_relays
    }

    fn dispatch_connect(
        &mut self,
        endpoint: &mut dyn Endpoint,
        address: SocksAddress,
        port: u16,
        reply_kind: ReplyKind,
    ) {
        self.mark_handshake_done();
        SocksServerMetrics::add(&self.metrics.connect_requests, 1);
        if !self.has_relay_capacity() {
            self.send_reply(endpoint, reply_kind, Socks5Reply::GeneralFailure, ZERO_ADDR);
            endpoint.close();
            return;
        }
        let client = endpoint.handle();
        let shared = match address {
            SocksAddress::Ip(ip) => connect::begin_connect_literal(
                Arc::clone(&self.policy),
                Arc::clone(&self.runtime),
                Arc::clone(&self.metrics),
                client,
                SocketAddr::new(ip, port),
            ),
            SocksAddress::Domain(host) => connect::begin_connect(
                &self.dns,
                Arc::clone(&self.policy),
                Arc::clone(&self.runtime),
                Arc::clone(&self.metrics),
                client,
                &host,
                port,
            ),
        };
        self.phase = Phase::AwaitingUpstream(shared, reply_kind);
    }

    fn dispatch_bind(&mut self, endpoint: &mut dyn Endpoint, address: SocksAddress, reply_kind: ReplyKind) {
        self.mark_handshake_done();
        SocksServerMetrics::add(&self.metrics.bind_requests, 1);
        if !self.has_relay_capacity() {
            self.send_reply(endpoint, reply_kind, Socks5Reply::GeneralFailure, ZERO_ADDR);
            endpoint.close();
            return;
        }
        // BIND's DST.ADDR is the peer address the client already knows
        // out-of-band (e.g. from a prior CONNECT or a PORT-style exchange)
        // — an unspecified address means "accept from anyone", a concrete
        // literal means "accept only from this address". A domain name has
        // no real-world precedent here worth an async DNS round trip for,
        // so it's rejected outright rather than silently treated as "any
        // peer allowed" (which would quietly drop the peer check).
        let expected_peer = match address {
            SocksAddress::Ip(ip) if ip.is_unspecified() => None,
            SocksAddress::Ip(ip) => Some(ip),
            SocksAddress::Domain(_) => {
                self.send_reply(endpoint, reply_kind, Socks5Reply::AddressTypeNotSupported, ZERO_ADDR);
                endpoint.close();
                return;
            }
        };
        let client = endpoint.handle();
        match bind::begin_bind(
            &self.runtime,
            Arc::clone(&self.policy),
            Arc::clone(&self.metrics),
            client,
            expected_peer,
            self.bind_accept_timeout,
        ) {
            Ok((bound, shared)) => {
                SocksServerMetrics::add(&self.metrics.active_bind_waits, 1);
                self.send_reply(endpoint, reply_kind, Socks5Reply::Succeeded, bound);
                self.phase = Phase::AwaitingBindPeer(shared, reply_kind);
            }
            Err(_) => {
                self.send_reply(endpoint, reply_kind, Socks5Reply::GeneralFailure, ZERO_ADDR);
                endpoint.close();
            }
        }
    }

    fn dispatch_udp_associate(&mut self, endpoint: &mut dyn Endpoint, address: SocksAddress) {
        self.mark_handshake_done();
        SocksServerMetrics::add(&self.metrics.udp_associate_requests, 1);
        if !self.has_relay_capacity() {
            self.send_reply(endpoint, ReplyKind::Socks5, Socks5Reply::GeneralFailure, ZERO_ADDR);
            endpoint.close();
            return;
        }
        // DST.ADDR here is the address the client will send its own
        // datagrams from — used only as a plausibility check on inbound
        // datagrams (see `crate::udp_associate`), not a target. A
        // wildcard means "use whatever the TCP connection's own peer
        // address is"; a domain name has no real-world precedent worth
        // an async DNS round trip for, so (mirroring the same scope
        // decision `dispatch_bind` makes for its DST.ADDR) it's rejected
        // outright.
        let expected_client_ip = match address {
            SocksAddress::Ip(ip) if ip.is_unspecified() => {
                match endpoint.remote_addr().ok().and_then(|a| a.as_socket_addr()) {
                    Some(addr) => addr.ip(),
                    None => {
                        self.send_reply(endpoint, ReplyKind::Socks5, Socks5Reply::GeneralFailure, ZERO_ADDR);
                        endpoint.close();
                        return;
                    }
                }
            }
            SocksAddress::Ip(ip) => ip,
            SocksAddress::Domain(_) => {
                self.send_reply(endpoint, ReplyKind::Socks5, Socks5Reply::AddressTypeNotSupported, ZERO_ADDR);
                endpoint.close();
                return;
            }
        };
        // The client-facing UDP socket must bind the same local interface
        // this TCP connection is already on — its address becomes the
        // reply's BND.ADDR, so an unspecified bind would report an
        // address (0.0.0.0/::) nothing can actually send a datagram to.
        let local_ip = local_bound_addr(endpoint).ip();
        let client = endpoint.handle();
        let shared = udp_associate::begin_udp_associate(
            &self.runtime,
            Arc::clone(&self.dns),
            Arc::clone(&self.policy),
            Arc::clone(&self.metrics),
            client,
            expected_client_ip,
            local_ip,
        );
        self.phase = Phase::AwaitingUdpAssociate(shared);
    }

    /// Encode and send a reply in whichever framing `reply_kind` calls
    /// for — SOCKS4/4a's coarser granted/rejected plus a real bound
    /// address (used for BIND; CONNECT always passes the zero address),
    /// or SOCKS5's full reply-code-plus-address form.
    fn send_reply(&self, endpoint: &mut dyn Endpoint, reply_kind: ReplyKind, reply: Socks5Reply, bound: SocketAddr) {
        match reply_kind {
            ReplyKind::Socks4 => {
                endpoint.send(&wire::encode_socks4_reply(Socks4Reply::from_socks5(reply), bound));
            }
            ReplyKind::Socks5 => {
                endpoint.send(&wire::encode_socks5_reply(reply, bound));
            }
        }
    }

    /// Check for (and act on) a CONNECT outcome that's arrived while in
    /// [`Phase::AwaitingUpstream`] — a no-op in any other phase, or if
    /// nothing has arrived yet.
    fn poll_connect_outcome(&mut self, endpoint: &mut dyn Endpoint) {
        let (shared, reply_kind) = match &self.phase {
            Phase::AwaitingUpstream(shared, reply_kind) => (Arc::clone(shared), *reply_kind),
            _ => return,
        };
        let Some(outcome) = shared.take_outcome() else {
            return;
        };
        match outcome {
            ConnectOutcome::Connected(upstream) => {
                let bound = local_bound_addr(endpoint);
                self.send_reply(endpoint, reply_kind, Socks5Reply::Succeeded, bound);
                shared.activity.mark_established(&self.metrics);
                crate::relay::arm_idle_timer(
                    Arc::clone(&shared.activity),
                    endpoint.handle(),
                    upstream.clone(),
                    self.idle_timeout,
                );
                self.phase = Phase::Relay(upstream, Arc::clone(&shared.activity));
            }
            ConnectOutcome::Failed(reply) => {
                self.send_reply(endpoint, reply_kind, reply, ZERO_ADDR);
                endpoint.close();
            }
        }
    }

    /// Same as [`Self::poll_connect_outcome`], for [`Phase::AwaitingBindPeer`].
    fn poll_bind_outcome(&mut self, endpoint: &mut dyn Endpoint) {
        let (shared, reply_kind) = match &self.phase {
            Phase::AwaitingBindPeer(shared, reply_kind) => (Arc::clone(shared), *reply_kind),
            _ => return,
        };
        let Some(outcome) = shared.take_outcome() else {
            return;
        };
        shared.stop_waiting(&self.metrics);
        match outcome {
            BindOutcome::Accepted(peer, peer_addr) => {
                self.send_reply(endpoint, reply_kind, Socks5Reply::Succeeded, peer_addr);
                shared.activity.mark_established(&self.metrics);
                crate::relay::arm_idle_timer(
                    Arc::clone(&shared.activity),
                    endpoint.handle(),
                    peer.clone(),
                    self.idle_timeout,
                );
                self.phase = Phase::Relay(peer, Arc::clone(&shared.activity));
            }
            BindOutcome::Failed(reply) => {
                self.send_reply(endpoint, reply_kind, reply, ZERO_ADDR);
                endpoint.close();
            }
        }
    }

    /// Same as [`Self::poll_connect_outcome`], for
    /// [`Phase::AwaitingUdpAssociate`].
    fn poll_udp_associate_outcome(&mut self, endpoint: &mut dyn Endpoint) {
        let shared = match &self.phase {
            Phase::AwaitingUdpAssociate(shared) => Arc::clone(shared),
            _ => return,
        };
        let Some(outcome) = shared.take_outcome() else {
            return;
        };
        match outcome {
            UdpAssociateOutcome::Ready => {
                self.send_reply(endpoint, ReplyKind::Socks5, Socks5Reply::Succeeded, shared.bound_addr());
                SocksServerMetrics::add(&self.metrics.active_udp_associations, 1);
                udp_associate::arm_idle_timer(Arc::clone(&shared), endpoint.handle(), self.udp_idle_timeout);
                self.phase = Phase::UdpAssociated(shared);
            }
            UdpAssociateOutcome::Failed(reply) => {
                self.send_reply(endpoint, ReplyKind::Socks5, reply, ZERO_ADDR);
                endpoint.close();
            }
        }
    }

    fn select_socks5_method(&self, offered: &[u8]) -> Option<u8> {
        if self.authenticator.is_some() {
            offered.contains(&0x02).then_some(0x02)
        } else {
            offered.contains(&0x00).then_some(0x00)
        }
    }
}

/// The endpoint's own local address, or the zero address if it can't be
/// determined — used as a CONNECT/BIND success reply's bound address.
fn local_bound_addr(endpoint: &dyn Endpoint) -> SocketAddr {
    endpoint
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket_addr())
        .unwrap_or(ZERO_ADDR)
}

impl ProtocolHandler for SocksConnectionHandler {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        SocksServerMetrics::add(&self.metrics.connections, 1);
        let flag = Arc::clone(&self.handshake_done);
        let conn = endpoint.handle();
        endpoint.schedule_timer(
            self.handshake_timeout,
            Box::new(move || {
                if !flag.load(Ordering::Acquire) {
                    conn.close();
                }
            }),
        );
    }

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            match &self.phase {
                Phase::AwaitingUpstream(..) => self.poll_connect_outcome(endpoint),
                Phase::AwaitingBindPeer(..) => self.poll_bind_outcome(endpoint),
                Phase::AwaitingUdpAssociate(..) => self.poll_udp_associate_outcome(endpoint),
                _ => {}
            }

            loop {
                match &self.phase {
                    Phase::VersionDetect => {
                        let Some(&first) = data.first() else {
                            return;
                        };
                        self.phase = match first {
                            wire::VERSION_4 => Phase::Socks4Request,
                            wire::VERSION_5 => Phase::Socks5Greeting,
                            _ => {
                                endpoint.close();
                                return;
                            }
                        };
                    }
                    Phase::Socks4Request => match wire::parse_socks4_request(data) {
                        ParseResult::Incomplete => return,
                        ParseResult::Invalid => {
                            endpoint.close();
                            return;
                        }
                        ParseResult::Complete(req, n) => {
                            *data = &data[n..];
                            if self.authenticator.is_some() {
                                // SOCKS4 carries no credential field, so a
                                // configured authenticator can never be
                                // honored for it — reject outright rather than
                                // silently treating USERID as an identity.
                                self.send_reply(endpoint, ReplyKind::Socks4, Socks5Reply::NotAllowed, ZERO_ADDR);
                                endpoint.close();
                                return;
                            }
                            match req.command {
                                SocksCommand::Connect => {
                                    self.dispatch_connect(endpoint, req.address, req.port, ReplyKind::Socks4);
                                }
                                SocksCommand::Bind => {
                                    self.dispatch_bind(endpoint, req.address, ReplyKind::Socks4);
                                }
                                SocksCommand::UdpAssociate => {
                                    // No SOCKS4 equivalent; tracked separately
                                    // for SOCKS5 only.
                                    self.send_reply(endpoint, ReplyKind::Socks4, Socks5Reply::CommandNotSupported, ZERO_ADDR);
                                    endpoint.close();
                                }
                            }
                            return;
                        }
                    },
                    Phase::Socks5Greeting => match wire::parse_socks5_greeting(data) {
                        ParseResult::Incomplete => return,
                        ParseResult::Invalid => {
                            endpoint.close();
                            return;
                        }
                        ParseResult::Complete(greeting, n) => {
                            *data = &data[n..];
                            match self.select_socks5_method(&greeting.methods) {
                                Some(0x02) => {
                                    endpoint.send(&wire::encode_method_selection(0x02));
                                    self.phase = Phase::Socks5Auth;
                                }
                                Some(_) => {
                                    endpoint.send(&wire::encode_method_selection(0x00));
                                    self.phase = Phase::Socks5Request;
                                }
                                None => {
                                    endpoint.send(&wire::encode_method_selection(0xff));
                                    endpoint.close();
                                    return;
                                }
                            }
                        }
                    },
                    Phase::Socks5Auth => match wire::parse_user_password_request(data) {
                        ParseResult::Incomplete => return,
                        ParseResult::Invalid => {
                            endpoint.close();
                            return;
                        }
                        ParseResult::Complete(req, n) => {
                            *data = &data[n..];
                            // `authenticator` is always `Some` here: it's the
                            // only way `select_socks5_method` selects 0x02.
                            let ok = self
                                .authenticator
                                .as_ref()
                                .is_some_and(|a| a.verify(&req.username, &req.password));
                            endpoint.send(&wire::encode_user_password_reply(ok));
                            if ok {
                                SocksServerMetrics::add(&self.metrics.auth_ok, 1);
                                self.phase = Phase::Socks5Request;
                            } else {
                                SocksServerMetrics::add(&self.metrics.auth_fail, 1);
                                endpoint.close();
                                return;
                            }
                        }
                    },
                    Phase::Socks5Request => match wire::parse_socks5_request(data) {
                        ParseResult::Incomplete => return,
                        ParseResult::Invalid => {
                            // The dominant real-world cause is an ATYP outside
                            // {IPv4, domain name, IPv6} — send the specific
                            // RFC 1928 §6 reply for that rather than a bare
                            // close, matching how a malformed/unsupported
                            // request is reported once version and command
                            // framing are already known-good (both were
                            // already committed to by reaching this phase).
                            endpoint.send(&wire::encode_socks5_reply(Socks5Reply::AddressTypeNotSupported, ZERO_ADDR));
                            endpoint.close();
                            return;
                        }
                        ParseResult::Complete(req, n) => {
                            *data = &data[n..];
                            match req.command {
                                SocksCommand::Connect => {
                                    self.dispatch_connect(endpoint, req.address, req.port, ReplyKind::Socks5);
                                }
                                SocksCommand::Bind => {
                                    self.dispatch_bind(endpoint, req.address, ReplyKind::Socks5);
                                }
                                SocksCommand::UdpAssociate => {
                                    self.dispatch_udp_associate(endpoint, req.address);
                                }
                            }
                            return;
                        }
                    },
                    Phase::AwaitingUpstream(..) | Phase::AwaitingBindPeer(..) | Phase::AwaitingUdpAssociate(..) => {
                        return;
                    }
                    Phase::Relay(other, activity) => {
                        let counter = &self.metrics.bytes_upstream;
                        crate::relay::forward(activity, &activity.upstream, endpoint, other, counter, data);
                        *data = &[];
                        return;
                    }
                    Phase::UdpAssociated(..) => {
                        // No further protocol traffic is expected on this
                        // connection (RFC 1928 §7) — discard rather than
                        // error, in case a client sends an innocuous keepalive.
                        *data = &[];
                        return;
                    }
                }
            }
        });
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        match &self.phase {
            Phase::Relay(other, activity) => {
                activity.release_once(&self.metrics);
                other.close();
            }
            Phase::AwaitingBindPeer(shared, _) => {
                // The client disconnected before a BIND outcome ever
                // arrived (or before this handler got a chance to process
                // one) — `stop_waiting` is idempotent, so this is safe
                // regardless of whether `poll_bind_outcome` already ran.
                shared.stop_waiting(&self.metrics);
            }
            Phase::AwaitingUdpAssociate(shared) => {
                // Closes the race between this disconnect and the
                // sockets still being opened on a setup thread — see
                // `UdpAssociateShared::abandon`'s doc comment.
                shared.abandon();
            }
            Phase::UdpAssociated(shared) => {
                shared.teardown();
                shared.release_once();
            }
            _ => {}
        }
    }

    fn error(&mut self, endpoint: &mut dyn Endpoint, _err: &io::Error) {
        endpoint.close();
    }
}
