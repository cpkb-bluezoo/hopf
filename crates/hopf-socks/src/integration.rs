// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Real TCP loopback round-trips through a `SocksService` (feature
//! `integration`). The server-side tests drive the raw wire protocol by
//! hand; the client-side tests exercise `SocksConnectHandler` against a
//! real `SocksService` instance, both against a plain TCP echo target
//! standing in for "the proxied destination."

#![cfg(feature = "integration")]

use std::io;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use hopf_core::tls::TlsRecordSink;
use hopf_core::{
    Endpoint, IpNet, PeerAcl, ProtocolHandler, Runtime, RuntimeConfig, SecurityInfo,
    SharedTlsConnector, TlsProtocolError, TlsVariant, VerifyRequest,
};
use hopf_dns::DnsResolver;

use crate::{
    socks_bind_config, socks_connect_config, socks_udp_associate_config, SocksAddress,
    SocksAuthenticator, SocksClientConfig, SocksClientVersion, SocksConnectionHandlerFactory,
    SocksPolicy, SocksService, SocksUdpDatagramHandler, SocksUdpSender,
};

struct AllowAll;
impl SocksPolicy for AllowAll {
    fn is_target_allowed(&self, _addr: IpAddr, _port: u16) -> bool {
        true
    }
}

struct DenyAll;
impl SocksPolicy for DenyAll {
    fn is_target_allowed(&self, _addr: IpAddr, _port: u16) -> bool {
        false
    }
}

struct FixedCredential {
    username: &'static str,
    password: &'static str,
}
impl SocksAuthenticator for FixedCredential {
    fn verify(&self, username: &str, password: &str) -> bool {
        username == self.username && password == self.password
    }
}

/// A trivial TCP echo server standing in for "the proxied target" —
/// started on a plain OS thread, not part of the `Runtime` under test.
fn start_echo_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    let n = match stream.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    if stream.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

/// A trivial UDP echo server standing in for "the proxied target" —
/// started on a plain OS thread, not part of the `Runtime` under test.
fn start_udp_echo_target() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, from)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..n], from);
        }
    });
    addr
}

fn start_socks_server(
    policy: Arc<dyn SocksPolicy>,
    authenticator: Option<Arc<dyn SocksAuthenticator>>,
) -> (Arc<Runtime>, SocketAddr) {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let mut factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), policy)
        .with_idle_timeout(Duration::from_secs(30));
    if let Some(a) = authenticator {
        factory = factory.with_authenticator(a);
    }
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let bound = service.start(&rt).unwrap();
    (rt, bound)
}

fn read_exact_within(stream: &mut TcpStream, n: usize, timeout: Duration) -> Vec<u8> {
    stream.set_read_timeout(Some(timeout)).unwrap();
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).unwrap();
    buf
}

#[test]
fn socks5_no_auth_connect_relays_bytes_to_the_target() {
    let target = start_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    } else {
        panic!("expected IPv4 echo target");
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[0], 0x05);
    assert_eq!(reply[1], 0x00, "expected Succeeded reply");

    client.write_all(b"hello, socks").unwrap();
    let echoed = read_exact_within(&mut client, b"hello, socks".len(), Duration::from_secs(5));
    assert_eq!(echoed, b"hello, socks");
}

#[test]
fn socks4_connect_relays_bytes_to_the_target() {
    let target = start_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&target.port().to_be_bytes());
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    } else {
        panic!("expected IPv4 echo target");
    }
    req.extend_from_slice(b"someuser");
    req.push(0);
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 8, Duration::from_secs(5));
    assert_eq!(reply[1], 0x5a, "expected Granted reply");

    client.write_all(b"ping").unwrap();
    assert_eq!(read_exact_within(&mut client, 4, Duration::from_secs(5)), b"ping");
}

#[test]
fn socks4a_magic_ip_resolves_the_hostname_before_connecting() {
    let target = start_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&target.port().to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 1]); // SOCKS4a magic IP
    req.push(0); // empty USERID
    req.extend_from_slice(b"localhost");
    req.push(0);
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 8, Duration::from_secs(5));
    assert_eq!(reply[1], 0x5a, "expected Granted reply");

    client.write_all(b"via-4a").unwrap();
    assert_eq!(read_exact_within(&mut client, 6, Duration::from_secs(5)), b"via-4a");
}

#[test]
fn socks5_username_password_auth_success_then_connect() {
    let target = start_echo_target();
    let auth: Arc<dyn SocksAuthenticator> = Arc::new(FixedCredential {
        username: "u",
        password: "p",
    });
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), Some(auth));

    let mut client = TcpStream::connect(proxy).unwrap();
    // Offer both no-auth and username/password; server must pick 0x02
    // since an authenticator is configured.
    client.write_all(&[0x05, 2, 0x00, 0x02]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x02]);

    let mut auth_req = vec![0x01, 1];
    auth_req.extend_from_slice(b"u");
    auth_req.push(1);
    auth_req.extend_from_slice(b"p");
    client.write_all(&auth_req).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x01, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x00);
}

#[test]
fn socks5_username_password_auth_failure_closes_the_connection() {
    let auth: Arc<dyn SocksAuthenticator> = Arc::new(FixedCredential {
        username: "u",
        password: "p",
    });
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), Some(auth));

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x02]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x02]);

    let mut auth_req = vec![0x01, 1];
    auth_req.extend_from_slice(b"u");
    auth_req.push(5);
    auth_req.extend_from_slice(b"wrong");
    client.write_all(&auth_req).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x01, 0x01]);

    // Server must close after a failed authentication (RFC 1929 §2).
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "expected connection closed");
}

#[test]
fn socks4_request_is_rejected_outright_when_an_authenticator_is_configured() {
    let target = start_echo_target();
    let auth: Arc<dyn SocksAuthenticator> = Arc::new(FixedCredential {
        username: "u",
        password: "p",
    });
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), Some(auth));

    let mut client = TcpStream::connect(proxy).unwrap();
    let mut req = vec![0x04, 0x01];
    req.extend_from_slice(&target.port().to_be_bytes());
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.push(0);
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 8, Duration::from_secs(5));
    assert_eq!(reply[1], 0x5b, "expected Rejected reply — SOCKS4 has no credential field");
}

#[test]
fn destination_policy_denial_sends_not_allowed_and_closes() {
    let target = start_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(DenyAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x02, "expected NotAllowed reply");

    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "expected connection closed");
}

/// Perform the SOCKS5 no-auth handshake and a UDP ASSOCIATE request with a
/// wildcard `DST.ADDR`, returning the connected control stream (which
/// must be kept alive for the association's lifetime) and the
/// client-facing UDP socket's bound address from Reply 1.
fn socks5_udp_associate(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x03, 0x00, 0x01];
    req.extend_from_slice(&[0, 0, 0, 0]);
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x00, "expected Succeeded reply");
    let bound = bound_addr_from_socks5_reply(&reply);
    (client, bound)
}

/// Encode a client-to-relay UDP ASSOCIATE datagram: RFC 1928 §7 header
/// naming `target`, wrapping `payload`.
fn encode_client_datagram(target: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0x00, 0x01];
    let IpAddr::V4(ip) = target.ip() else {
        panic!("test targets IPv4");
    };
    out.extend_from_slice(&ip.octets());
    out.extend_from_slice(&target.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}

#[test]
fn socks5_udp_associate_relays_datagrams_to_and_from_the_target() {
    let target = start_udp_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);
    let (_client, bound) = socks5_udp_associate(proxy);

    let client_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    client_udp.send_to(&encode_client_datagram(target, b"hello-udp"), bound).unwrap();

    let mut buf = [0u8; 512];
    let (n, from) = client_udp.recv_from(&mut buf).unwrap();
    assert_eq!(from, bound, "reply should come from the client-facing relay socket");
    let reply = &buf[..n];
    assert_eq!(reply[2], 0x00, "expected a standalone (non-fragmented) reply");
    assert_eq!(reply[3], 0x01);
    let reply_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7])), u16::from_be_bytes([reply[8], reply[9]]));
    assert_eq!(reply_addr, target, "reply's DST.ADDR should be the echo target");
    assert_eq!(&reply[10..], b"hello-udp");
}

#[test]
fn socks5_udp_associate_rejects_a_domain_name_dst_addr() {
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x03, 0x00, 0x03, 9];
    req.extend_from_slice(b"localhost");
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x08, "expected AddressTypeNotSupported reply");
}

#[test]
fn socks5_udp_associate_drops_a_non_standalone_fragment() {
    let target = start_udp_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);
    let (_client, bound) = socks5_udp_associate(proxy);

    let client_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_udp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let mut fragment = encode_client_datagram(target, b"fragment");
    fragment[2] = 0x01; // non-standalone FRAG
    client_udp.send_to(&fragment, bound).unwrap();

    // Nothing should come back for the dropped fragment; confirm the
    // relay is still alive by sending a real standalone datagram next and
    // getting only *that* one echoed.
    client_udp.send_to(&encode_client_datagram(target, b"real"), bound).unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = client_udp.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[10..n], b"real", "only the standalone datagram should have been relayed");
}

#[test]
fn socks5_udp_associate_silently_drops_a_datagram_the_policy_denies() {
    let target = start_udp_echo_target();
    let (_rt, proxy) = start_socks_server(Arc::new(DenyAll), None);
    let (_client, bound) = socks5_udp_associate(proxy);

    let client_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_udp.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    client_udp.send_to(&encode_client_datagram(target, b"blocked"), bound).unwrap();

    let mut buf = [0u8; 512];
    let err = client_udp.recv_from(&mut buf).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "expected no reply — RFC 1928 §7 has no error channel for a blocked datagram");
}

#[test]
fn socks5_udp_associate_closes_the_control_connection_after_the_idle_timeout() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll))
        .with_udp_idle_timeout(Duration::from_millis(200));
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let proxy = service.start(&rt).unwrap();

    let (mut client, _bound) = socks5_udp_associate(proxy);

    // No UDP traffic at all — the association should time out and close
    // the control connection within a couple of idle-timeout periods.
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "expected control connection closed");
}

fn bound_addr_from_socks5_reply(reply: &[u8]) -> SocketAddr {
    assert_eq!(reply[3], 0x01, "test targets bind on IPv4 loopback");
    let ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    let port = u16::from_be_bytes([reply[8], reply[9]]);
    SocketAddr::new(IpAddr::V4(ip), port)
}

#[test]
fn socks5_bind_relays_bytes_once_a_peer_connects() {
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    // Wildcard DST.ADDR: accept a connection from any peer.
    let mut req = vec![0x05, 0x02, 0x00, 0x01];
    req.extend_from_slice(&[0, 0, 0, 0]);
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply1 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply1[1], 0x00, "expected Succeeded (listening) reply");
    let bound = bound_addr_from_socks5_reply(&reply1);

    // Simulate the remote peer connecting back, as Reply 1 directed.
    let mut peer = TcpStream::connect(bound).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let reply2 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply2[1], 0x00, "expected Succeeded (connected) reply");

    client.write_all(b"from-client").unwrap();
    let mut buf = [0u8; 11];
    peer.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"from-client");

    peer.write_all(b"from-peer!!").unwrap();
    assert_eq!(read_exact_within(&mut client, 11, Duration::from_secs(5)), b"from-peer!!");
}

#[test]
fn socks4_bind_relays_bytes_once_a_peer_connects() {
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    let mut req = vec![0x04, 0x02]; // BIND
    req.extend_from_slice(&0u16.to_be_bytes());
    req.extend_from_slice(&[0, 0, 0, 0]); // wildcard: accept from any peer
    req.extend_from_slice(b"someuser");
    req.push(0);
    client.write_all(&req).unwrap();

    let reply1 = read_exact_within(&mut client, 8, Duration::from_secs(5));
    assert_eq!(reply1[1], 0x5a, "expected Granted (listening) reply");
    let bound_port = u16::from_be_bytes([reply1[2], reply1[3]]);
    let bound_ip = Ipv4Addr::new(reply1[4], reply1[5], reply1[6], reply1[7]);

    let mut peer = TcpStream::connect(SocketAddr::new(IpAddr::V4(bound_ip), bound_port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let reply2 = read_exact_within(&mut client, 8, Duration::from_secs(5));
    assert_eq!(reply2[1], 0x5a, "expected Granted (connected) reply");

    client.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    peer.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ping");
}

#[test]
fn socks5_bind_rejects_a_peer_that_does_not_match_the_requested_address() {
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    // Non-wildcard DST.ADDR naming an address the actual connecting peer
    // (127.0.0.1, from this same test process) will never match.
    let mut req = vec![0x05, 0x02, 0x00, 0x01];
    req.extend_from_slice(&[203, 0, 113, 1]); // TEST-NET-3, RFC 5737
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply1 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply1[1], 0x00);
    let bound = bound_addr_from_socks5_reply(&reply1);

    let _peer = TcpStream::connect(bound).unwrap();

    let reply2 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply2[1], 0x02, "expected NotAllowed reply — peer address does not match DST.ADDR");
}

#[test]
fn socks5_bind_applies_the_destination_policy_to_the_connecting_peer() {
    let (_rt, proxy) = start_socks_server(Arc::new(DenyAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x02, 0x00, 0x01];
    req.extend_from_slice(&[0, 0, 0, 0]);
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply1 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply1[1], 0x00);
    let bound = bound_addr_from_socks5_reply(&reply1);

    let _peer = TcpStream::connect(bound).unwrap();

    let reply2 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply2[1], 0x02, "expected NotAllowed reply from the destination policy");
}

#[test]
fn socks5_bind_times_out_if_no_peer_ever_connects() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll))
        .with_bind_accept_timeout(Duration::from_millis(200));
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let proxy = service.start(&rt).unwrap();

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x02, 0x00, 0x01];
    req.extend_from_slice(&[0, 0, 0, 0]);
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply1 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply1[1], 0x00);

    // No peer ever connects — the accept-wait should time out well within
    // a couple of timeout periods.
    let reply2 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply2[1], 0x06, "expected TtlExpired reply");
}

#[test]
fn socks5_bind_listener_stops_accepting_after_the_first_connection() {
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x02, 0x00, 0x01];
    req.extend_from_slice(&[0, 0, 0, 0]);
    req.extend_from_slice(&0u16.to_be_bytes());
    client.write_all(&req).unwrap();

    let reply1 = read_exact_within(&mut client, 10, Duration::from_secs(5));
    let bound = bound_addr_from_socks5_reply(&reply1);

    let _first_peer = TcpStream::connect(bound).unwrap();
    let _ = read_exact_within(&mut client, 10, Duration::from_secs(5));

    // The listener must already be gone: a second connection attempt to
    // the same bound address should fail to connect at all (single-use).
    let second = TcpStream::connect_timeout(&bound, Duration::from_secs(2));
    assert!(second.is_err(), "listener should have stopped accepting after the first connection");
}

#[test]
fn unreachable_target_gets_a_failure_reply_not_a_hang() {
    let (_rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    // Bind and immediately drop a listener to get a port nothing is
    // listening on, then connect to it deterministically (rather than
    // relying on an arbitrary unbound port, which can be flaky to bind
    // against depending on the OS's ephemeral-port reuse behavior). The
    // exact `io::ErrorKind` a dial to a closed local port produces is
    // platform/sandbox-dependent, so this only pins the reply's outcome
    // (dial failure is reported back, not left to hang) — not which of
    // RFC 1928 §6's several failure codes it maps to.
    let closed_addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = closed_addr.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&closed_addr.port().to_be_bytes());
    client.write_all(&req).unwrap();

    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_ne!(reply[1], 0x00, "expected a failure reply, not Succeeded");
}

/// Confirms the relay's idle timer actually closes an established relay
/// with no traffic — not just that the timer field is stored, which is
/// the exact gap this crate's design notes call out in a client config
/// this backlog is scoped against.
#[test]
fn established_relay_closes_after_the_idle_timeout_with_no_traffic() {
    let target = start_echo_target();
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll))
        .with_idle_timeout(Duration::from_millis(200));
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let proxy = service.start(&rt).unwrap();

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x00);

    // Send nothing further; the relay should close on its own well within
    // a couple of idle-timeout periods.
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "expected relay closed by idle timeout");
}

#[test]
fn handshake_timeout_closes_a_silent_client() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll))
        .with_handshake_timeout(Duration::from_millis(200));
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let proxy = service.start(&rt).unwrap();

    let mut client = TcpStream::connect(proxy).unwrap();
    // Deliberately send nothing at all.
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    assert_eq!(client.read(&mut buf).unwrap(), 0, "expected connection closed after the handshake timeout");
}

#[test]
fn handshake_timeout_does_not_close_an_established_relay() {
    let target = start_echo_target();
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll))
        .with_handshake_timeout(Duration::from_millis(150));
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let proxy = service.start(&rt).unwrap();

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x00);

    // Outlive the (short) handshake timeout window — the relay must still
    // be alive, since the handshake itself completed well before it.
    thread::sleep(Duration::from_millis(400));
    client.write_all(b"still-alive").unwrap();
    assert_eq!(read_exact_within(&mut client, 11, Duration::from_secs(5)), b"still-alive");
}

#[test]
fn per_source_acl_rejects_a_denied_peer() {
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll));
    let acl = PeerAcl {
        allow: vec![],
        deny: vec![IpNet::parse("127.0.0.1/32").unwrap()],
    };
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory).with_acl(acl);
    let proxy = service.start(&rt).unwrap();

    let mut client = TcpStream::connect(proxy).unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0u8; 1];
    // The TCP accept itself still succeeds (the ACL is enforced after
    // accept, at the hopf-core listener level) — the connection is then
    // dropped immediately, before any SOCKS handshake byte is ever sent.
    match client.read(&mut buf) {
        Ok(0) => {}
        Ok(n) => panic!("expected no data from a denied peer, got {n} byte(s)"),
        Err(e) => assert!(
            matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof),
            "unexpected error kind: {e:?}"
        ),
    }
}

#[test]
fn max_relays_rejects_once_at_capacity() {
    let target = start_echo_target();
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll))
        .with_max_relays(1);
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory);
    let proxy = service.start(&rt).unwrap();

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&target.port().to_be_bytes());

    // First CONNECT succeeds and occupies the one available slot; keep
    // its connection open so the relay stays active.
    let mut first = TcpStream::connect(proxy).unwrap();
    first.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut first, 2, Duration::from_secs(5)), vec![0x05, 0x00]);
    first.write_all(&req).unwrap();
    assert_eq!(read_exact_within(&mut first, 10, Duration::from_secs(5))[1], 0x00);

    // A second CONNECT is rejected outright — capacity is exhausted.
    let mut second = TcpStream::connect(proxy).unwrap();
    second.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut second, 2, Duration::from_secs(5)), vec![0x05, 0x00]);
    second.write_all(&req).unwrap();
    let reply2 = read_exact_within(&mut second, 10, Duration::from_secs(5));
    assert_eq!(reply2[1], 0x01, "expected GeneralFailure reply once at capacity");
}

/// Blocking [`TlsRecordSink`] collecting ciphertext-to-write and
/// plaintext-received in order — [`BlockingTlsClient`] drains/feeds these
/// between blocking socket reads, so this reactive engine can be driven
/// like a plain synchronous stream.
#[derive(Default)]
struct CollectingTlsSink {
    outbound: Vec<u8>,
    handshake_done: bool,
    inbound: Vec<u8>,
    error: Option<String>,
    peer_closed: bool,
}

impl TlsRecordSink for CollectingTlsSink {
    fn ciphertext_ready(&mut self, data: &[u8]) {
        self.outbound.extend_from_slice(data);
    }
    fn application_data(&mut self, plaintext: &[u8]) {
        self.inbound.extend_from_slice(plaintext);
    }
    fn handshake_complete(&mut self, _info: SecurityInfo) {
        self.handshake_done = true;
    }
    fn verification_requested(&mut self, _req: VerifyRequest) {
        // Purely informational: the engine already resolves this inline,
        // synchronously, in the same call, whenever `trust_store`/
        // `verify_override` is configured (as this test's connector
        // always is) — it doesn't wait for `feed_verification_result`.
    }
    fn protocol_error(&mut self, err: TlsProtocolError) {
        self.error.get_or_insert(err.message);
    }
    fn peer_closed(&mut self) {
        self.peer_closed = true;
    }
}

/// Minimal blocking `Read`/`Write` TLS client stream over
/// [`hopf_core::TlsVariant`] — a synchronous test double for `rustls`'s
/// own `StreamOwned`, since this test is exercising SOCKS-over-TLS
/// end-to-end (does `SocksService::with_tls` correctly wire an acceptor
/// in), not proving interop with an independent TLS implementation —
/// that's `hopf-tls`'s own dedicated interop suite's job.
struct BlockingTlsClient {
    stream: TcpStream,
    engine: TlsVariant,
    sink: CollectingTlsSink,
}

impl BlockingTlsClient {
    fn connect(connector: &SharedTlsConnector, stream: TcpStream, server_name: &str) -> io::Result<Self> {
        let mut engine = connector.connect(server_name)?;
        let mut sink = CollectingTlsSink::default();
        let mut stream = stream;
        engine.start(&mut sink);
        Self::flush_outbound(&mut stream, &mut sink)?;
        Self::check(&mut sink)?;
        while !sink.handshake_done {
            Self::pump_read(&mut stream, &mut engine, &mut sink)?;
        }
        Ok(Self { stream, engine, sink })
    }

    fn flush_outbound(stream: &mut TcpStream, sink: &mut CollectingTlsSink) -> io::Result<()> {
        if !sink.outbound.is_empty() {
            stream.write_all(&sink.outbound)?;
            sink.outbound.clear();
        }
        Ok(())
    }

    fn check(sink: &mut CollectingTlsSink) -> io::Result<()> {
        if let Some(msg) = sink.error.take() {
            return Err(io::Error::new(io::ErrorKind::Other, format!("TLS error: {msg}")));
        }
        if sink.peer_closed {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "peer closed the connection"));
        }
        Ok(())
    }

    fn pump_read(stream: &mut TcpStream, engine: &mut TlsVariant, sink: &mut CollectingTlsSink) -> io::Result<()> {
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed"));
        }
        engine.feed_ciphertext_all(&buf[..n], sink);
        Self::flush_outbound(stream, sink)?;
        Self::check(sink)
    }
}

impl Read for BlockingTlsClient {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.sink.inbound.is_empty() {
            if self.sink.peer_closed {
                return Ok(0);
            }
            Self::pump_read(&mut self.stream, &mut self.engine, &mut self.sink)?;
        }
        let n = buf.len().min(self.sink.inbound.len());
        buf[..n].copy_from_slice(&self.sink.inbound[..n]);
        self.sink.inbound.drain(..n);
        Ok(n)
    }
}

impl Write for BlockingTlsClient {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.engine.send_application_data(buf, &mut self.sink);
        Self::flush_outbound(&mut self.stream, &mut self.sink)?;
        Self::check(&mut self.sink)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn socks_over_tls_completes_a_connect_relay() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
    let acceptor = hopf_core::acceptor_from_pem(&cert_path, &key_path, &[]).unwrap();

    let target = start_echo_target();
    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let dns = Arc::new(DnsResolver::for_runtime(&rt).unwrap());
    let factory = SocksConnectionHandlerFactory::new(dns, Arc::clone(&rt), Arc::new(AllowAll));
    let service = SocksService::new("127.0.0.1:0".parse().unwrap(), factory).with_tls(acceptor);
    let proxy = service.start(&rt).unwrap();

    // The cert is self-signed, so it's its own trust anchor — same
    // `connector_from_pem(ca_path, ...)` shape used throughout this
    // workspace's other tests for a pinned single-CA connector.
    let connector = hopf_core::connector_from_pem(&cert_path, &[]).unwrap();
    let sock = TcpStream::connect(proxy).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut tls = BlockingTlsClient::connect(&connector, sock, "localhost").unwrap();

    tls.write_all(&[0x05, 1, 0x00]).unwrap();
    tls.flush().unwrap();
    let mut buf = [0u8; 2];
    tls.read_exact(&mut buf).unwrap();
    assert_eq!(buf, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    if let IpAddr::V4(v4) = target.ip() {
        req.extend_from_slice(&v4.octets());
    }
    req.extend_from_slice(&target.port().to_be_bytes());
    tls.write_all(&req).unwrap();
    tls.flush().unwrap();
    let mut reply = [0u8; 10];
    tls.read_exact(&mut reply).unwrap();
    assert_eq!(reply[1], 0x00);

    tls.write_all(b"tls-relay").unwrap();
    tls.flush().unwrap();
    let mut echoed = [0u8; 9];
    tls.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"tls-relay");
}

// ---------------------------------------------------------------------
// Client-side (`SocksConnectHandler`) tests, against a real `SocksService`.
// ---------------------------------------------------------------------

/// Test-only inner [`ProtocolHandler`]: sends a fixed payload as soon as
/// the tunnel is up, records whatever comes back, and records any error
/// (which is how a handshake failure is reported — see
/// `SocksConnectHandler`'s doc comment).
struct ClientProbe {
    connected: Arc<AtomicBool>,
    received: Arc<Mutex<Vec<u8>>>,
    error_message: Arc<Mutex<Option<String>>>,
    send_on_connect: &'static [u8],
}

impl ProtocolHandler for ClientProbe {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        self.connected.store(true, Ordering::Release);
        if !self.send_on_connect.is_empty() {
            endpoint.send(self.send_on_connect);
        }
    }

    fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.received.lock().unwrap().extend_from_slice(data);
            *data = &[];
        });
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn error(&mut self, _endpoint: &mut dyn Endpoint, err: &io::Error) {
        *self.error_message.lock().unwrap() = Some(err.to_string());
    }
}

/// Poll `condition` until it's true or `timeout` elapses; panics on
/// timeout with `what` in the message.
fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration, what: &str) {
    let start = std::time::Instant::now();
    while !condition() {
        if start.elapsed() > timeout {
            panic!("timed out waiting for: {what}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn client_connects_through_a_socks5_no_auth_proxy_to_the_target() {
    let target = start_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    let cfg = socks_connect_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        target.ip().to_string(),
        target.port(),
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"hello-through-proxy",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| connected.load(Ordering::Acquire), Duration::from_secs(5), "client tunnel established");
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "echoed payload received back through the tunnel",
    );
    assert_eq!(&*received.lock().unwrap(), b"hello-through-proxy");
    assert!(error_message.lock().unwrap().is_none());
}

#[test]
fn client_connects_through_a_socks4_proxy_to_the_target() {
    let target = start_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    let cfg = socks_connect_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks4),
        target.ip().to_string(),
        target.port(),
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"via-socks4",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| connected.load(Ordering::Acquire), Duration::from_secs(5), "client tunnel established");
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "echoed payload received back through the tunnel",
    );
    assert_eq!(&*received.lock().unwrap(), b"via-socks4");
    assert!(error_message.lock().unwrap().is_none());
}

#[test]
fn client_connects_through_a_socks4a_proxy_using_a_hostname_target() {
    let target = start_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    // "localhost" forces the SOCKS4a hostname-extension path rather than
    // the direct-IPv4 one, since it doesn't parse as an `IpAddr`.
    let cfg = socks_connect_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks4),
        "localhost",
        target.port(),
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"via-socks4a",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| connected.load(Ordering::Acquire), Duration::from_secs(5), "client tunnel established");
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "echoed payload received back through the tunnel",
    );
    assert_eq!(&*received.lock().unwrap(), b"via-socks4a");
}

#[test]
fn client_connects_through_a_socks5_proxy_requiring_credentials() {
    let target = start_echo_target();
    let auth: Arc<dyn SocksAuthenticator> = Arc::new(FixedCredential {
        username: "u",
        password: "p",
    });
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), Some(auth));

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    let cfg = socks_connect_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5).with_credentials("u", "p"),
        target.ip().to_string(),
        target.port(),
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"authenticated",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| connected.load(Ordering::Acquire), Duration::from_secs(5), "client tunnel established");
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "echoed payload received back through the tunnel",
    );
    assert_eq!(&*received.lock().unwrap(), b"authenticated");
}

#[test]
fn client_reports_an_error_when_the_proxy_rejects_wrong_credentials() {
    let target = start_echo_target();
    let auth: Arc<dyn SocksAuthenticator> = Arc::new(FixedCredential {
        username: "u",
        password: "p",
    });
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), Some(auth));

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    let cfg = socks_connect_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5).with_credentials("u", "wrong"),
        target.ip().to_string(),
        target.port(),
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(
        || error_message.lock().unwrap().is_some(),
        Duration::from_secs(5),
        "an error reported for rejected credentials",
    );
    assert!(!connected.load(Ordering::Acquire), "inner handler must not see connected() on a failed handshake");
}

#[test]
fn client_reports_an_error_when_the_destination_policy_denies_the_target() {
    let target = start_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(DenyAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    let cfg = socks_connect_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        target.ip().to_string(),
        target.port(),
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(
        || error_message.lock().unwrap().is_some(),
        Duration::from_secs(5),
        "an error reported for a policy-denied target",
    );
    assert!(!connected.load(Ordering::Acquire));
}

#[test]
fn client_handshake_timeout_reports_an_error_when_the_peer_never_replies() {
    // A raw listener that accepts a connection and then sends nothing at
    // all — standing in for a proxy that hangs mid-handshake.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stuck_proxy = listener.local_addr().unwrap();
    thread::spawn(move || {
        // Keep the accepted connection alive (don't let it drop and
        // reset) but never write or read from it.
        if let Ok((stream, _)) = listener.accept() {
            std::mem::forget(stream);
        }
    });

    let rt = Arc::new(Runtime::start(RuntimeConfig::default()).unwrap());
    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let (connected2, received2, error2) = (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message));

    let cfg = socks_connect_config(
        stuck_proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5).with_handshake_timeout(Duration::from_millis(200)),
        "93.184.216.34",
        443,
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(
        || error_message.lock().unwrap().is_some(),
        Duration::from_secs(5),
        "a handshake-timeout error",
    );
    assert!(!connected.load(Ordering::Acquire));
}

// ---------------------------------------------------------------------
// Client-side BIND (`SocksBindHandler`) tests, against a real
// `SocksService` (which already implements the server side of BIND).
// ---------------------------------------------------------------------

#[test]
fn client_binds_through_a_socks5_proxy_and_relays_to_the_connecting_peer() {
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let bound_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (connected2, received2, error2, bound2) =
        (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message), Arc::clone(&bound_addr));

    let on_bound: Arc<dyn Fn(SocketAddr) + Send + Sync> = Arc::new(move |addr| {
        *bound2.lock().unwrap() = Some(addr);
    });

    let cfg = socks_bind_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        SocksAddress::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        0,
        on_bound,
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"via-bind",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| bound_addr.lock().unwrap().is_some(), Duration::from_secs(5), "listening address known");
    let listen_addr = bound_addr.lock().unwrap().unwrap();

    // Simulate the remote peer connecting, as the caller would relay the
    // listening address to it out-of-band.
    let mut peer = TcpStream::connect(listen_addr).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let mut greeting = [0u8; 8];
    peer.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"via-bind");
    assert!(connected.load(Ordering::Acquire));

    peer.write_all(b"reply-from-peer").unwrap();
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "peer reply received through the tunnel",
    );
    assert_eq!(&*received.lock().unwrap(), b"reply-from-peer");
    assert!(error_message.lock().unwrap().is_none());
}

#[test]
fn client_binds_through_a_socks4_proxy_and_relays_to_the_connecting_peer() {
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let bound_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (connected2, received2, error2, bound2) =
        (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message), Arc::clone(&bound_addr));

    let on_bound: Arc<dyn Fn(SocketAddr) + Send + Sync> = Arc::new(move |addr| {
        *bound2.lock().unwrap() = Some(addr);
    });

    let cfg = socks_bind_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks4),
        SocksAddress::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        0,
        on_bound,
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"via-bind4",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| bound_addr.lock().unwrap().is_some(), Duration::from_secs(5), "listening address known");
    let listen_addr = bound_addr.lock().unwrap().unwrap();

    let mut peer = TcpStream::connect(listen_addr).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let mut greeting = [0u8; 9];
    peer.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"via-bind4");
    assert!(connected.load(Ordering::Acquire));

    peer.write_all(b"pong").unwrap();
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "peer reply received through the tunnel",
    );
    assert_eq!(&*received.lock().unwrap(), b"pong");
}

#[test]
fn client_bind_reports_an_error_when_the_destination_policy_denies_the_peer() {
    let (rt, proxy) = start_socks_server(Arc::new(DenyAll), None);

    let connected = Arc::new(AtomicBool::new(false));
    let received = Arc::new(Mutex::new(Vec::new()));
    let error_message = Arc::new(Mutex::new(None));
    let bound_addr: Arc<Mutex<Option<SocketAddr>>> = Arc::new(Mutex::new(None));
    let (connected2, received2, error2, bound2) =
        (Arc::clone(&connected), Arc::clone(&received), Arc::clone(&error_message), Arc::clone(&bound_addr));

    let on_bound: Arc<dyn Fn(SocketAddr) + Send + Sync> = Arc::new(move |addr| {
        *bound2.lock().unwrap() = Some(addr);
    });

    let cfg = socks_bind_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        SocksAddress::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        0,
        on_bound,
        move || {
            Box::new(ClientProbe {
                connected: Arc::clone(&connected2),
                received: Arc::clone(&received2),
                error_message: Arc::clone(&error2),
                send_on_connect: b"",
            }) as Box<dyn ProtocolHandler>
        },
    );
    rt.connect(cfg).unwrap();

    wait_until(|| bound_addr.lock().unwrap().is_some(), Duration::from_secs(5), "listening address known");
    let listen_addr = bound_addr.lock().unwrap().unwrap();

    // The connecting peer is denied by the destination policy (checked
    // against the connecting peer's own address for BIND) — the client
    // should observe a failure on the *second* reply, not a hang.
    let _peer = TcpStream::connect(listen_addr).unwrap();

    wait_until(
        || error_message.lock().unwrap().is_some(),
        Duration::from_secs(5),
        "an error reported for a policy-denied peer",
    );
    assert!(!connected.load(Ordering::Acquire));
}

// ---------------------------------------------------------------------
// Client-side UDP ASSOCIATE (`SocksUdpAssociateHandler`) tests, against a
// real `SocksService` (which already implements the server side).
// ---------------------------------------------------------------------

type ReceivedDatagrams = Arc<Mutex<Vec<(SocketAddr, Vec<u8>)>>>;

struct RecordingUdpHandler {
    received: ReceivedDatagrams,
}

impl SocksUdpDatagramHandler for RecordingUdpHandler {
    fn on_datagram(&mut self, target: SocketAddr, data: &[u8]) {
        self.received.lock().unwrap().push((target, data.to_vec()));
    }
}

#[test]
fn client_udp_associate_relays_datagrams_to_and_from_the_target() {
    let target = start_udp_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let sender: Arc<Mutex<Option<SocksUdpSender>>> = Arc::new(Mutex::new(None));
    let received: ReceivedDatagrams = Arc::new(Mutex::new(Vec::new()));
    let (sender2, received2) = (Arc::clone(&sender), Arc::clone(&received));

    let on_ready: Arc<dyn Fn(SocksUdpSender) + Send + Sync> = Arc::new(move |s| {
        *sender2.lock().unwrap() = Some(s);
    });

    let cfg = socks_udp_associate_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        Arc::clone(&rt),
        on_ready,
        move || Box::new(RecordingUdpHandler { received: Arc::clone(&received2) }) as Box<dyn SocksUdpDatagramHandler>,
    );
    rt.connect(cfg).unwrap();

    wait_until(|| sender.lock().unwrap().is_some(), Duration::from_secs(5), "UDP association ready");
    let sender = sender.lock().unwrap().clone().unwrap();

    sender.send_to(target, b"hello-udp-client");
    wait_until(
        || !received.lock().unwrap().is_empty(),
        Duration::from_secs(5),
        "echoed datagram received back through the association",
    );
    let (from, payload) = received.lock().unwrap()[0].clone();
    assert_eq!(from, target);
    assert_eq!(payload, b"hello-udp-client");
}

#[test]
fn client_udp_associate_exchanges_multiple_datagrams() {
    let target = start_udp_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let sender: Arc<Mutex<Option<SocksUdpSender>>> = Arc::new(Mutex::new(None));
    let received: ReceivedDatagrams = Arc::new(Mutex::new(Vec::new()));
    let (sender2, received2) = (Arc::clone(&sender), Arc::clone(&received));

    let on_ready: Arc<dyn Fn(SocksUdpSender) + Send + Sync> = Arc::new(move |s| {
        *sender2.lock().unwrap() = Some(s);
    });

    let cfg = socks_udp_associate_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        Arc::clone(&rt),
        on_ready,
        move || Box::new(RecordingUdpHandler { received: Arc::clone(&received2) }) as Box<dyn SocksUdpDatagramHandler>,
    );
    rt.connect(cfg).unwrap();

    wait_until(|| sender.lock().unwrap().is_some(), Duration::from_secs(5), "UDP association ready");
    let sender = sender.lock().unwrap().clone().unwrap();

    for i in 0..5u8 {
        sender.send_to(target, &[i]);
    }
    wait_until(
        || received.lock().unwrap().len() >= 5,
        Duration::from_secs(5),
        "all five echoed datagrams received",
    );
    let mut payloads: Vec<u8> = received.lock().unwrap().iter().map(|(_, p)| p[0]).collect();
    payloads.sort_unstable();
    assert_eq!(payloads, vec![0, 1, 2, 3, 4]);
}

#[test]
fn client_udp_associate_silently_drops_a_datagram_the_policy_denies() {
    let target = start_udp_echo_target();
    let (rt, proxy) = start_socks_server(Arc::new(DenyAll), None);

    let sender: Arc<Mutex<Option<SocksUdpSender>>> = Arc::new(Mutex::new(None));
    let received: ReceivedDatagrams = Arc::new(Mutex::new(Vec::new()));
    let (sender2, received2) = (Arc::clone(&sender), Arc::clone(&received));

    let on_ready: Arc<dyn Fn(SocksUdpSender) + Send + Sync> = Arc::new(move |s| {
        *sender2.lock().unwrap() = Some(s);
    });

    let cfg = socks_udp_associate_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks5),
        Arc::clone(&rt),
        on_ready,
        move || Box::new(RecordingUdpHandler { received: Arc::clone(&received2) }) as Box<dyn SocksUdpDatagramHandler>,
    );
    rt.connect(cfg).unwrap();

    // The association itself still succeeds — the destination policy is
    // checked per datagram, not at ASSOCIATE-request time (the request
    // names no target).
    wait_until(|| sender.lock().unwrap().is_some(), Duration::from_secs(5), "UDP association ready");
    let sender = sender.lock().unwrap().clone().unwrap();

    sender.send_to(target, b"blocked");
    thread::sleep(Duration::from_millis(500));
    assert!(
        received.lock().unwrap().is_empty(),
        "expected no reply — RFC 1928 §7 has no error channel for a blocked datagram"
    );
}

#[test]
fn client_udp_associate_rejects_socks4_outright() {
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let sender: Arc<Mutex<Option<SocksUdpSender>>> = Arc::new(Mutex::new(None));
    let sender2 = Arc::clone(&sender);
    let on_ready: Arc<dyn Fn(SocksUdpSender) + Send + Sync> = Arc::new(move |s| {
        *sender2.lock().unwrap() = Some(s);
    });

    let cfg = socks_udp_associate_config(
        proxy,
        SocksClientConfig::new(SocksClientVersion::Socks4),
        Arc::clone(&rt),
        on_ready,
        || {
            Box::new(RecordingUdpHandler {
                received: Arc::new(Mutex::new(Vec::new())),
            }) as Box<dyn SocksUdpDatagramHandler>
        },
    );
    rt.connect(cfg).unwrap();

    thread::sleep(Duration::from_millis(300));
    assert!(sender.lock().unwrap().is_none(), "SOCKS4 has no UDP ASSOCIATE — on_ready must never fire");
}

/// More than the loopback socket buffers and a connection's outbound limit
/// can hold between them.
const MORE_THAN_FITS: usize = 32 * 1024 * 1024;

/// A CONNECT through a fresh proxy: the client's end and the target's.
fn relayed_pair() -> (Arc<Runtime>, TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let (rt, proxy) = start_socks_server(Arc::new(AllowAll), None);

    let mut client = TcpStream::connect(proxy).unwrap();
    client.write_all(&[0x05, 1, 0x00]).unwrap();
    assert_eq!(read_exact_within(&mut client, 2, Duration::from_secs(5)), vec![0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&target.port().to_be_bytes());
    client.write_all(&req).unwrap();
    let reply = read_exact_within(&mut client, 10, Duration::from_secs(5));
    assert_eq!(reply[1], 0x00, "expected Succeeded reply");

    let (accepted, _) = listener.accept().unwrap();
    (rt, client, accepted)
}

/// Send far more than can be buffered from `from` while `to` reads nothing,
/// then read it all. The sender must be made to wait, and nothing be lost.
fn a_slow_reader_holds_the_sender_back(mut from: TcpStream, mut to: TcpStream) {
    let byte = |i: usize| (i / 7 % 251) as u8;
    let mut writing = from.try_clone().unwrap();
    writing.set_write_timeout(Some(Duration::from_secs(30))).unwrap();
    let writer = thread::spawn(move || {
        let data: Vec<u8> = (0..MORE_THAN_FITS).map(byte).collect();
        writing.write_all(&data)
    });

    thread::sleep(Duration::from_secs(1));
    assert!(!writer.is_finished(), "everything was accepted from the sender with nothing reading it");

    to.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut got = 0;
    let mut buf = vec![0u8; 64 * 1024];
    while got < MORE_THAN_FITS {
        let n = match to.read(&mut buf) {
            Ok(0) => panic!("relay closed after {got} of {MORE_THAN_FITS} bytes"),
            Ok(n) => n,
            Err(e) => panic!("after {got} of {MORE_THAN_FITS} bytes: {e}"),
        };
        assert!(buf[..n].iter().enumerate().all(|(i, &b)| b == byte(got + i)), "corrupted near byte {got}");
        got += n;
    }
    writer.join().unwrap().unwrap();
    // Still usable.
    from.write_all(b"after").unwrap();
    assert_eq!(read_exact_within(&mut to, 5, Duration::from_secs(5)), b"after");
}

#[test]
fn a_slow_target_holds_the_client_back() {
    let (_rt, client, target) = relayed_pair();
    a_slow_reader_holds_the_sender_back(client, target);
}

#[test]
fn a_slow_client_holds_the_target_back() {
    let (_rt, client, target) = relayed_pair();
    a_slow_reader_holds_the_sender_back(target, client);
}

/// What was sent before the sender closed is still delivered, however long the
/// receiver takes to read it.
#[test]
fn nothing_is_lost_when_a_held_back_sender_closes() {
    let (_rt, mut client, mut target) = relayed_pair();
    let writer = thread::spawn(move || client.write_all(&vec![7u8; MORE_THAN_FITS]));
    thread::sleep(Duration::from_millis(500));
    target.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut got = Vec::new();
    target.read_to_end(&mut got).unwrap();
    writer.join().unwrap().unwrap();
    assert_eq!(got.len(), MORE_THAN_FITS);
}

#[test]
fn both_directions_carry_far_more_than_fits_at_once() {
    let (_rt, client, target) = relayed_pair();
    let ends = [(client.try_clone().unwrap(), 1u8), (target.try_clone().unwrap(), 2u8)];
    let writers = ends.map(|(mut end, byte)| {
        thread::spawn(move || end.write_all(&vec![byte; MORE_THAN_FITS]))
    });
    let readers = [(client, 2u8), (target, 1u8)].map(|(mut end, byte)| {
        thread::spawn(move || {
            end.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let mut got = 0;
            while got < MORE_THAN_FITS {
                let n = end.read(&mut buf).unwrap();
                assert!(n > 0, "closed after {got} bytes");
                assert!(buf[..n].iter().all(|&b| b == byte));
                got += n;
            }
            // Kept open until the other direction is done too.
            end
        })
    });
    let _ends = readers.map(|reader| reader.join().unwrap());
    for writer in writers {
        writer.join().unwrap().unwrap();
    }
}

/// A side that goes away while the other is held back still takes the relay
/// down, so the sender does not wait for ever.
#[test]
fn a_reader_that_leaves_releases_a_held_back_sender() {
    let (_rt, client, mut target) = relayed_pair();
    target.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let writer = thread::spawn(move || target.write_all(&vec![0u8; MORE_THAN_FITS]));
    thread::sleep(Duration::from_millis(500));
    drop(client);
    let err = writer.join().unwrap().expect_err("the relay should have closed");
    assert!(
        !matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
        "still waiting: {err}"
    );
}
