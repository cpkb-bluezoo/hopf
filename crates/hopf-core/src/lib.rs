// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Hopf core: thread-per-core reactor and transport-agnostic endpoint substrate.
//!
//! # Overview
//!
//! - [`Runtime`] owns worker [`mio`] reactors, an accept loop, and a
//!   [`StorageExecutor`] for blocking filesystem work.
//! - Accepted **or dialed** TCP connections are pinned to one reactor for life
//!   (affinity). [`Runtime::add_tcp_listener`] and [`Runtime::connect`] are peers.
//! - Protocols implement [`ProtocolHandler`] and talk to the peer through [`Endpoint`].
//! - Use [`ConnHandle`] / [`StorageExecutor::submit`] to run blocking work off-loop
//!   and hop results back via [`Endpoint::execute`].

#![warn(missing_docs)]

pub mod acl;
pub mod asn1;
pub mod binding;
pub mod bufpool;
mod byte_queue;
#[doc(hidden)]
pub use byte_queue::ByteQueue;
pub mod lines;
pub mod composition;
pub mod connector;
pub mod crypto;
pub mod dtls;
pub mod dtls12;
pub mod endpoint;
pub mod error;
pub mod feed;
pub mod handle;
pub mod handler;
pub mod limits;
pub mod listener;
pub mod peer_addr;
pub mod peer_cred;
pub mod pem;
pub mod pool;
pub mod quota;
pub mod retry;
pub mod runtime;
pub mod security;
pub mod service;
pub mod storage;
pub mod telemetry;
#[cfg(feature = "testing")]
pub mod testing;
pub mod tls;
pub mod udp;

mod accept;
mod cmd;
mod connection;
mod proxy_protocol;
mod reactor;
mod timer;

pub use bytes::Bytes;
pub use acl::{AcceptRateLimit, IpNet, PeerAcl};
pub use binding::BindingId;
pub use bufpool::BufferPool;
pub use cmd::ReactorHandle;
pub use composition::{
    Composition, CompositionRegistry, CompositionXmlError, CompositionXmlResult,
};
pub use connector::{TcpConnParams, TcpConnectorConfig, UnixConnectorConfig, DEFAULT_WRITE_STALL_TIMEOUT};
pub use endpoint::{Endpoint, TimerHandle, WriteReadyCallback, WRITE_HIGH_WATER};
pub use error::StartTlsError;
pub use feed::{Feed, FeedReader, GenReader};
pub use handle::{ConnHandle, ConnHandleBackend, EndpointTask, ExecuteFn, Task};
pub use lines::take_crlf_line;
pub use loopbuf::LoopBuf;
pub use handler::{forward_slice, with_slice, NopHandler, ProtocolHandler};
pub use listener::{
    HandlerFactory, Listener, TcpListenerConfig, UnixListenerConfig, DEFAULT_BUFFER_SIZE,
    DEFAULT_MAX_NET_IN, DEFAULT_MAX_NET_OUT,
};
pub use limits::ConnectionSlot;
pub use peer_addr::PeerAddr;
pub use proxy_protocol::ProxyTlv;
pub use peer_cred::{PeerCredAllowlist, PeerCredentials};
pub use pool::{Pool, PoolConfig, PooledConn};
pub use quota::{
    CounterQuota, MemoryQuotaManager, Quota, QuotaManager, QuotaPolicy, QuotaSource, QuotaTracker,
    QuotaVerdict, UnlimitedQuota, UnlimitedQuotaManager, UNLIMITED,
};
pub use retry::{RetryBound, RetryPolicy, RetryState, Retryable};
pub use runtime::{Runtime, RuntimeConfig};
pub use security::SecurityInfo;
pub use service::Service;
pub use storage::{StorageConfig, StorageError, StorageExecutor};
pub use telemetry::{
    clear_process_telemetry, emit_connection_log, emit_log, log_error, log_warn,
    qlog_export_enabled, set_qlog_export_enabled, set_process_telemetry, subsystem_log,
    AttrValue, LogLevel, LogRecord, NopTelemetry, TelemetryHook, QLOG_EVENTS_DRAFT_SUFFIX, QLOG_GROUP_ID,
    QLOG_SCHEMA, QLOG_SCHEMA_QUIC, QLOG_VANTAGE_POINT,
};
pub use tls::{
    acceptor_from_pem, acceptor_from_pem_tls12, acceptor_from_pem_tls12_with_client_auth,
    acceptor_from_credentials, acceptor_from_credentials_tls12, acceptor_from_credentials_with_client_auth,
    acceptor_from_credentials_with_sni, acceptor_from_pem_bytes, acceptor_from_pem_tls12_bytes,
    connector_from_pem_bytes, connector_from_pem_bytes_with_tcp_version_policy, connector_from_pem_tls12_bytes,
    acceptor_from_pem_with_client_auth, acceptor_from_pem_with_sni,
    acceptor_from_pem_with_tcp_version_policy, acceptor_requiring_supported_versions, acceptor_with_alpn,
    acceptor_with_record_size_limit,
    connector_from_pem, connector_from_pem_tls12, connector_from_pem_tls12_with_client_cert,
    connector_from_pem_with_tcp_version_policy,
    connector_from_pem_with_client_cert, connector_with_alpn, connector_with_record_size_limit, connector_with_verify_override, insecure_connector, insecure_connector_tls12,
    public_trust_connector, server_credentials_from_pem, server_credentials_from_pem_bytes, ClientAuthPolicy, HandshakeConfig,
    HandshakeEngine, HandshakeMode, HandshakeRole, NopTlsEventSink, QuicSecrets, RecordSizeLimits,
    ClientTlsBuilder, ClientTrustSource, ClientVerifyOverride, ServerCredentials, ServerCredentialsResolver, ServerTlsBuilder, SharedTlsAcceptor, SharedTlsConnector, StoredTls12Ticket, TicketKeys,
    Tls12ClientTicketStore, Tls12Config, Tls12Role,
    TlsAcceptor, TlsConnector, TlsEventSink, TcpTlsVersionPolicy, TlsProtocolError, TlsTimerKind, TlsVariant,
    VerifyOverride, VerifyRequest, VerifyResult, TLS12_SUPPORTED_CIPHER_SUITES,
    TLS12_TICKET_LIFETIME_SECS,
};
pub use udp::UdpDatagramHandler;

/// Crate version string from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod tests {
    use super::VERSION;

    #[test]
    fn version_is_nonempty() {
        assert!(!VERSION.is_empty());
    }

    #[cfg(feature = "integration")]
    mod integration {
        use std::io::{Read, Write};
        use std::net::{SocketAddr, TcpStream};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use crate::*;

    struct EchoHandler;

    impl ProtocolHandler for EchoHandler {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                endpoint.send(data);
                *data = &[];
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    /// Sends `payload` once on connect, records whatever comes back.
    struct EchoOnceClientHandler {
        got: Arc<Mutex<Vec<u8>>>,
        payload: &'static [u8],
    }

    impl ProtocolHandler for EchoOnceClientHandler {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            endpoint.send(self.payload);
        }

        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                self.got.lock().unwrap().extend_from_slice(data);
                *data = &[];
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    /// On any receive, sends back `endpoint.remote_addr()` as text instead
    /// of echoing the received bytes — lets a test observe what address
    /// the connection resolved to *after* any PROXY protocol header has
    /// been parsed off the front of the stream.
    struct RemoteAddrOnReceive;

    impl ProtocolHandler for RemoteAddrOnReceive {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                *data = &[];
                let addr = endpoint.remote_addr().unwrap().to_string();
                endpoint.send(addr.as_bytes());
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    /// Reports both addresses and any AWS VPC endpoint ID as text the
    /// moment `connected()` fires, then ignores everything else. Lets a
    /// test observe what a server-speaks-first handler (SMTP, say) would
    /// snapshot in `connected()`.
    struct AddrsOnConnected;

    impl ProtocolHandler for AddrsOnConnected {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            let msg = format!(
                "{} {} {}",
                endpoint.remote_addr().unwrap(),
                endpoint.local_addr().unwrap(),
                crate::ProxyTlv::aws_vpce_id(endpoint.proxy_tlvs()).unwrap_or("-"),
            );
            endpoint.send(msg.as_bytes());
        }

        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
            crate::with_slice(buf, |data| *data = &[]);
        }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    /// A fresh, collision-free UNIX domain socket path under the OS temp
    /// dir — `cargo test` runs tests in parallel, so a fixed path shared by
    /// multiple `#[test]`s in this module would race.
    fn unique_unix_socket_path(label: &str) -> PathBuf {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("hopf-test-{label}-{}-{n}.sock", std::process::id()))
    }

    /// Leaves a partial line unconsumed in `data` for the next receive (compact).
    struct LineEcho;

    impl ProtocolHandler for LineEcho {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                while let Some(pos) = data.iter().position(|&b| b == b'\n') {
                    let line = &data[..=pos];
                    endpoint.send(line);
                    *data = &data[pos + 1..];
                }
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    struct PanicOnce {
        done: Arc<Mutex<bool>>,
    }

    impl ProtocolHandler for PanicOnce {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                *data = &[];
                let mut g = self.done.lock().unwrap();
                if !*g {
                    *g = true;
                    panic!("intentional handler panic");
                }
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    /// On any receive, read `path` via StorageExecutor and write bytes to the peer.
    struct FileOffload {
        storage: Arc<StorageExecutor>,
        path: PathBuf,
        work_thread: Arc<Mutex<Option<String>>>,
        callback_is_reactor: Arc<AtomicBool>,
    }

    impl ProtocolHandler for FileOffload {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                *data = &[];
                let path = self.path.clone();
                let work_thread = Arc::clone(&self.work_thread);
                let callback_is_reactor = Arc::clone(&self.callback_is_reactor);
                let handle = endpoint.handle();
                self.storage.submit(endpoint, move || {
                    let name = std::thread::current().name().unwrap_or("").to_string();
                    *work_thread.lock().unwrap() = Some(name);
                    std::fs::read(&path).map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
                }, move |result| {
                    let name = std::thread::current().name().unwrap_or("").to_string();
                    callback_is_reactor.store(name.starts_with("hopf-reactor-"), Ordering::SeqCst);
                    match result {
                        Ok(bytes) => handle.send(bytes),
                        Err(_) => handle.close(),
                    }
                });
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    /// On any receive, push a few chunks (with tiny delays, to exercise
    /// real cross-call ordering rather than one atomic write) via
    /// `StorageExecutor::submit_streamed`, then close.
    struct StreamOffload {
        storage: Arc<StorageExecutor>,
        callback_fired: Arc<AtomicBool>,
    }

    impl ProtocolHandler for StreamOffload {
        fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                *data = &[];
                let callback_fired = Arc::clone(&self.callback_fired);
                let handle_for_close = endpoint.handle();
                self.storage.submit_streamed(
                    endpoint.handle(),
                    move |handle| {
                        for chunk in [&b"one-"[..], &b"two-"[..], &b"three"[..]] {
                            handle.send(chunk.to_vec());
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
                    },
                    move |result| {
                        assert!(result.is_ok());
                        callback_fired.store(true, Ordering::SeqCst);
                        handle_for_close.close();
                    },
                );
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    fn wait_connect(addr: SocketAddr) -> TcpStream {
        for _ in 0..50 {
            if let Ok(s) = TcpStream::connect(addr) {
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                return s;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("failed to connect to {addr}");
    }


    #[test]
    fn echo_two_clients() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                || Box::new(EchoHandler) as Box<dyn ProtocolHandler>,
            ))
            .unwrap();

        let mut c1 = wait_connect(addr);
        let mut c2 = wait_connect(addr);
        c1.write_all(b"hello").unwrap();
        c2.write_all(b"world").unwrap();

        let mut b1 = [0u8; 16];
        let mut b2 = [0u8; 16];
        let n1 = c1.read(&mut b1).unwrap();
        let n2 = c2.read(&mut b2).unwrap();
        assert_eq!(&b1[..n1], b"hello");
        assert_eq!(&b2[..n2], b"world");

        rt.shutdown();
    }

    /// Regression test for issue #340: a UNIX domain socket listener and a
    /// UNIX domain socket client dial, both through the real `Runtime`
    /// entry points, exchanging real bytes over a real socket path — not
    /// just that the types compile.
    #[test]
    fn unix_listener_and_client_echo_round_trip() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let path = unique_unix_socket_path("echo");
        let (bound_path, _) = rt
            .add_unix_listener(UnixListenerConfig::new(path.clone(), || {
                Box::new(EchoHandler) as Box<dyn ProtocolHandler>
            }))
            .unwrap();
        assert_eq!(bound_path, path);

        let got = Arc::new(Mutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        rt.connect_unix(UnixConnectorConfig::new(path.clone(), move || {
            Box::new(EchoOnceClientHandler {
                got: Arc::clone(&got2),
                payload: b"hello-over-unix-socket",
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

        for _ in 0..100 {
            if got.lock().unwrap().as_slice() == b"hello-over-unix-socket" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"hello-over-unix-socket");

        rt.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    /// Regression test for issue #340: a UNIX listener's peer-credential
    /// allowlist must actually permit a peer whose real (kernel-reported)
    /// uid matches — not just fail closed for everyone.
    #[test]
    fn unix_listener_peer_allowlist_permits_a_matching_uid() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let path = unique_unix_socket_path("allow");
        let our_uid = unsafe { libc::getuid() };
        rt.add_unix_listener(
            UnixListenerConfig::new(path.clone(), || Box::new(EchoHandler) as Box<dyn ProtocolHandler>)
                .with_peer_allowlist(PeerCredAllowlist {
                    allow_uids: vec![our_uid],
                    allow_gids: vec![],
                }),
        )
        .unwrap();

        let got = Arc::new(Mutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        rt.connect_unix(UnixConnectorConfig::new(path.clone(), move || {
            Box::new(EchoOnceClientHandler {
                got: Arc::clone(&got2),
                payload: b"allowed",
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

        for _ in 0..100 {
            if got.lock().unwrap().as_slice() == b"allowed" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            got.lock().unwrap().as_slice(),
            b"allowed",
            "peer allowlist wrongly denied our own uid"
        );

        rt.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    /// Regression test for issue #340: a UNIX listener's peer-credential
    /// allowlist must actually deny a peer whose real (kernel-reported) uid
    /// doesn't match any configured entry — not something self-reported by
    /// the peer, so a real accepted connection is the only way to prove
    /// the check is wired up to the kernel, not skipped.
    #[test]
    fn unix_listener_peer_allowlist_denies_a_non_matching_uid() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let path = unique_unix_socket_path("deny");
        rt.add_unix_listener(
            UnixListenerConfig::new(path.clone(), || Box::new(EchoHandler) as Box<dyn ProtocolHandler>)
                .with_peer_allowlist(PeerCredAllowlist {
                    allow_uids: vec![999_999],
                    allow_gids: vec![],
                }),
        )
        .unwrap();

        let got = Arc::new(Mutex::new(Vec::new()));
        let got2 = Arc::clone(&got);
        rt.connect_unix(UnixConnectorConfig::new(path.clone(), move || {
            Box::new(EchoOnceClientHandler {
                got: Arc::clone(&got2),
                payload: b"denied",
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

        // Give the (rejected) connection plenty of time to *not* echo
        // anything back — the accept-time check is local and instant, so
        // this margin is about proving absence, not racing a slow peer.
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            got.lock().unwrap().is_empty(),
            "peer allowlist should have denied uid 999999"
        );

        rt.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    /// Regression test for issue #342: a listener with
    /// `with_proxy_protocol()` enabled must recover the client address
    /// from a real PROXY protocol v1 header sent as the first bytes on the
    /// wire — not just parse the header type-level, but actually rewrite
    /// what `Endpoint::remote_addr()` reports for the rest of the
    /// connection's life.
    #[test]
    fn tcp_listener_proxy_protocol_v1_rewrites_remote_addr() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(RemoteAddrOnReceive) as Box<dyn ProtocolHandler>
                })
                .with_proxy_protocol(),
            )
            .unwrap();

        let mut c = wait_connect(addr);
        c.write_all(b"PROXY TCP4 203.0.113.7 198.51.100.1 56324 443\r\n")
            .unwrap();
        c.write_all(b"ping").unwrap();

        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"203.0.113.7:56324");

        rt.shutdown();
    }

    /// Regression test for issue #342: same as the v1 test above, but for
    /// the binary v2 wire format.
    #[test]
    fn tcp_listener_proxy_protocol_v2_rewrites_remote_addr() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(RemoteAddrOnReceive) as Box<dyn ProtocolHandler>
                })
                .with_proxy_protocol(),
            )
            .unwrap();

        let mut header: Vec<u8> = vec![
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, // sig
            0x21, // version 2, command PROXY
            0x11, // AF_INET, STREAM
        ];
        header.extend_from_slice(&12u16.to_be_bytes());
        header.extend_from_slice(&[203, 0, 113, 9]); // src ip
        header.extend_from_slice(&[198, 51, 100, 1]); // dst ip
        header.extend_from_slice(&56325u16.to_be_bytes()); // src port
        header.extend_from_slice(&443u16.to_be_bytes()); // dst port

        let mut c = wait_connect(addr);
        c.write_all(&header).unwrap();
        c.write_all(b"ping").unwrap();

        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"203.0.113.9:56325");

        rt.shutdown();
    }

    /// Regression test for issue #523: `connected()` must not fire on a
    /// PROXY listener until the header has been parsed, so a
    /// server-speaks-first handler sees the proxied source *and*
    /// destination addresses rather than the relay's socket addresses.
    #[test]
    fn tcp_listener_proxy_protocol_addresses_visible_in_connected() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(AddrsOnConnected) as Box<dyn ProtocolHandler>
                })
                .with_proxy_protocol(),
            )
            .unwrap();

        let mut c = wait_connect(addr);
        // Give a premature connected() every chance to run before the header.
        std::thread::sleep(Duration::from_millis(100));
        c.write_all(b"PROXY TCP4 203.0.113.7 198.51.100.1 56324 25\r\n")
            .unwrap();

        let mut buf = [0u8; 128];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"203.0.113.7:56324 198.51.100.1:25 -");

        rt.shutdown();
    }

    /// Issue #523: v2 destination address and TLVs reach the handler.
    #[test]
    fn tcp_listener_proxy_protocol_v2_destination_and_tlvs_visible_in_connected() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(AddrsOnConnected) as Box<dyn ProtocolHandler>
                })
                .with_proxy_protocol(),
            )
            .unwrap();

        let vpce = b"vpce-0123456789abcdef0";
        let mut tlv = vec![crate::ProxyTlv::AWS];
        tlv.extend_from_slice(&((vpce.len() + 1) as u16).to_be_bytes());
        tlv.push(crate::ProxyTlv::AWS_SUBTYPE_VPCE_ID);
        tlv.extend_from_slice(vpce);
        let mut header: Vec<u8> = vec![
            0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, // sig
            0x21, // version 2, command PROXY
            0x11, // AF_INET, STREAM
        ];
        header.extend_from_slice(&(12 + tlv.len() as u16).to_be_bytes());
        header.extend_from_slice(&[203, 0, 113, 9]);
        header.extend_from_slice(&[198, 51, 100, 1]);
        header.extend_from_slice(&56325u16.to_be_bytes());
        header.extend_from_slice(&25u16.to_be_bytes());
        header.extend_from_slice(&tlv);

        let mut c = wait_connect(addr);
        c.write_all(&header).unwrap();

        let mut buf = [0u8; 128];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(
            &buf[..n],
            b"203.0.113.9:56325 198.51.100.1:25 vpce-0123456789abcdef0"
        );

        rt.shutdown();
    }

    /// Regression test for issue #342: a listener with
    /// `with_proxy_protocol()` enabled must close a connection whose first
    /// bytes are not a valid PROXY protocol header, rather than treating
    /// them as the start of application data — this listener is only
    /// meant to be reached via a relay that always sends one, so a missing
    /// header is a misconfiguration to fail on, not fall back from.
    #[test]
    fn tcp_listener_proxy_protocol_rejects_connection_without_header() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(RemoteAddrOnReceive) as Box<dyn ProtocolHandler>
                })
                .with_proxy_protocol(),
            )
            .unwrap();

        let mut c = wait_connect(addr);
        c.write_all(b"not a proxy protocol header\r\n").unwrap();

        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).unwrap_or(0);
        assert_eq!(n, 0, "connection should have been closed, not echoed to");

        rt.shutdown();
    }

    #[test]
    fn submit_streamed_pushes_chunks_in_order_then_fires_callback() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            ..Default::default()
        })
        .unwrap();
        let callback_fired = Arc::new(AtomicBool::new(false));
        let callback_fired2 = Arc::clone(&callback_fired);
        let storage: Arc<StorageExecutor> = Arc::clone(rt.storage());
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                move || {
                    Box::new(StreamOffload {
                        storage: Arc::clone(&storage),
                        callback_fired: Arc::clone(&callback_fired2),
                    }) as Box<dyn ProtocolHandler>
                },
            ))
            .unwrap();

        let mut c = wait_connect(addr);
        c.write_all(b"go").unwrap();

        let mut received = Vec::new();
        c.read_to_end(&mut received).unwrap();
        assert_eq!(received, b"one-two-three");
        assert!(callback_fired.load(Ordering::SeqCst));

        rt.shutdown();
    }

    #[test]
    fn line_echo_preserves_partial() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                || Box::new(LineEcho) as Box<dyn ProtocolHandler>,
            ))
            .unwrap();

        let mut c = wait_connect(addr);
        c.write_all(b"hel").unwrap();
        std::thread::sleep(Duration::from_millis(30));
        c.set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = [0u8; 16];
        assert!(c.read(&mut buf).is_err());

        c.write_all(b"lo\n").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello\n");

        rt.shutdown();
    }

    #[test]
    fn handler_panic_isolates_connection() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            ..Default::default()
        })
        .unwrap();
        let flag = Arc::new(Mutex::new(false));
        let flag2 = Arc::clone(&flag);
        let (_addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                move || {
                    Box::new(PanicOnce {
                        done: Arc::clone(&flag2),
                    }) as Box<dyn ProtocolHandler>
                },
            ))
            .unwrap();
        let (addr2, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                || Box::new(EchoHandler) as Box<dyn ProtocolHandler>,
            ))
            .unwrap();

        let mut bad = wait_connect(_addr);
        let _ = bad.write_all(b"x");
        std::thread::sleep(Duration::from_millis(50));

        let mut good = wait_connect(addr2);
        good.write_all(b"ok").unwrap();
        let mut buf = [0u8; 8];
        let n = good.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"ok");

        rt.shutdown();
    }

    #[test]
    fn storage_reads_file_off_reactor() {
        let dir = std::env::temp_dir().join("hopf-storage-test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("payload.txt");
        std::fs::write(&path, b"from-disk").unwrap();

        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            storage: StorageConfig {
                threads: 2,
                queue_capacity: 16,
            },
            fips: false,
            ..Default::default()
        })
        .unwrap();

        let work_thread = Arc::new(Mutex::new(None));
        let callback_is_reactor = Arc::new(AtomicBool::new(false));
        let storage = Arc::clone(rt.storage());
        let path_for_factory = path.clone();
        let wt = Arc::clone(&work_thread);
        let cir = Arc::clone(&callback_is_reactor);

        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                move || {
                    Box::new(FileOffload {
                        storage: Arc::clone(&storage),
                        path: path_for_factory.clone(),
                        work_thread: Arc::clone(&wt),
                        callback_is_reactor: Arc::clone(&cir),
                    }) as Box<dyn ProtocolHandler>
                },
            ))
            .unwrap();

        let mut c = wait_connect(addr);
        c.write_all(b"go").unwrap();
        let mut buf = [0u8; 32];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"from-disk");

        let worker_name = work_thread.lock().unwrap().clone().unwrap();
        assert!(
            worker_name.starts_with("hopf-storage-"),
            "work ran on {worker_name}"
        );
        assert!(
            callback_is_reactor.load(Ordering::SeqCst),
            "callback must run on a reactor thread"
        );

        rt.shutdown();
        let _ = std::fs::remove_file(&path);
    }

    struct GiveHandle {
        tx: Mutex<Option<std::sync::mpsc::Sender<ConnHandle>>>,
    }

    impl ProtocolHandler for GiveHandle {
        fn connected(&mut self, endpoint: &mut dyn Endpoint) {
            if let Some(tx) = self.tx.lock().unwrap().take() {
                let _ = tx.send(endpoint.handle());
            }
        }

        fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                *data = &[];
        });
    }

        fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

        fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
    }

    #[test]
    fn storage_rejects_when_saturated() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            storage: StorageConfig {
                threads: 1,
                queue_capacity: 1,
            },
            fips: false,
            ..Default::default()
        })
        .unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                move || {
                    Box::new(GiveHandle {
                        tx: Mutex::new(Some(tx.clone())),
                    }) as Box<dyn ProtocolHandler>
                },
            ))
            .unwrap();

        let _c = wait_connect(addr);
        let handle = rx.recv_timeout(Duration::from_secs(2)).unwrap();

        let gate = Arc::new(std::sync::Barrier::new(2));
        let gate2 = Arc::clone(&gate);
        rt.storage().submit_on(
            handle.clone(),
            move || {
                gate2.wait();
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            },
            |_| {},
        );
        // Wait until the worker is blocked inside the job (queue empty again).
        std::thread::sleep(Duration::from_millis(50));
        rt.storage()
            .submit_on(handle.clone(), || Ok(()), |_| {});

        let rejected = Arc::new(AtomicBool::new(false));
        let rejected2 = Arc::clone(&rejected);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        rt.storage().submit_on(handle, || Ok(()), move |r| {
            if matches!(r, Err(StorageError::Rejected)) {
                rejected2.store(true, Ordering::SeqCst);
            }
            let _ = done_tx.send(());
        });

        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(
            rejected.load(Ordering::SeqCst),
            "expected Rejected when storage queue is full"
        );

        gate.wait();
        rt.shutdown();
    }

    /// Effective capacity is `threads + queue_capacity`, not `queue_capacity`
    /// alone — a job a worker has already dequeued no longer occupies a
    /// buffered slot, so `threads` more can be running concurrently on top
    /// of the queue. This pins that exact boundary down: with `threads: 1,
    /// queue_capacity: 3`, exactly 4 submissions are admitted (1 running +
    /// 3 queued) before the 5th is rejected.
    #[test]
    fn storage_capacity_is_threads_plus_queue_capacity() {
        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            storage: StorageConfig {
                threads: 1,
                queue_capacity: 3,
            },
            fips: false,
            ..Default::default()
        })
        .unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                move || {
                    Box::new(GiveHandle {
                        tx: Mutex::new(Some(tx.clone())),
                    }) as Box<dyn ProtocolHandler>
                },
            ))
            .unwrap();

        let _c = wait_connect(addr);
        let handle = rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Occupy the single worker so nothing dequeues further submissions.
        let gate = Arc::new(std::sync::Barrier::new(2));
        let gate2 = Arc::clone(&gate);
        rt.storage().submit_on(
            handle.clone(),
            move || {
                gate2.wait();
                Ok::<(), Box<dyn std::error::Error + Send + Sync>>(())
            },
            |_| {},
        );
        std::thread::sleep(Duration::from_millis(50));

        // Three more fit in the queue (threads=1 running + queue_capacity=3
        // queued == capacity 4 total already admitted).
        for _ in 0..3 {
            rt.storage().submit_on(handle.clone(), || Ok(()), |_| {});
        }
        assert_eq!(rt.storage().pending_count(), 4);

        // A 5th is over capacity and must be rejected immediately.
        let rejected = Arc::new(AtomicBool::new(false));
        let rejected2 = Arc::clone(&rejected);
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        rt.storage().submit_on(handle, || Ok(()), move |r| {
            if matches!(r, Err(StorageError::Rejected)) {
                rejected2.store(true, Ordering::SeqCst);
            }
            let _ = done_tx.send(());
        });
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(rejected.load(Ordering::SeqCst), "expected 5th submission rejected");

        gate.wait();
        rt.shutdown();
    }

    #[test]
    fn dial_echo_peer_of_listen() {
        use crate::TcpConnectorConfig;

        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            ..Default::default()
        })
        .unwrap();
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                || Box::new(EchoHandler) as Box<dyn ProtocolHandler>,
            ))
            .unwrap();

        let got = Arc::new(Mutex::new(Vec::new()));
        let got2 = Arc::clone(&got);

        struct DialEcho {
            got: Arc<Mutex<Vec<u8>>>,
            sent: bool,
        }

        impl ProtocolHandler for DialEcho {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                endpoint.send(b"ping");
                self.sent = true;
            }

            fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                    self.got.lock().unwrap().extend_from_slice(data);
                    *data = &[];
                    endpoint.close();
        });
    }

            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
        }

        rt.connect(TcpConnectorConfig::new(addr, move || {
            Box::new(DialEcho {
                got: Arc::clone(&got2),
                sent: false,
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

        for _ in 0..100 {
            if got.lock().unwrap().as_slice() == b"ping" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"ping");
        rt.shutdown();
    }

    #[test]
    fn composition_add_remove_listener() {
        use crate::Composition;

        let mut comp = Composition::new(RuntimeConfig {
            worker_threads: 1,
            ..Default::default()
        })
        .unwrap();
        comp.listen_tcp(TcpListenerConfig::new(
            "127.0.0.1:0".parse().unwrap(),
            || Box::new(EchoHandler) as Box<dyn ProtocolHandler>,
        ))
        .unwrap();

        let addr = comp.primary_addr().unwrap();
        let id = comp.bindings[0];
        let mut c = wait_connect(addr);
        c.write_all(b"hi").unwrap();
        let mut buf = [0u8; 8];
        let n = c.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"hi");

        comp.remove_binding(id);
        std::thread::sleep(Duration::from_millis(50));
        // New connects should fail once the listener is gone.
        assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_err());
        comp.shutdown();
    }

    #[test]
    fn acl_denies_peer() {
        use crate::{IpNet, PeerAcl};

        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 1,
            ..Default::default()
        })
        .unwrap();
        let deny_loopback = PeerAcl {
            allow: Vec::new(),
            deny: vec![IpNet::parse("127.0.0.0/8").unwrap()],
        };
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new(
                    "127.0.0.1:0".parse().unwrap(),
                    || Box::new(EchoHandler) as Box<dyn ProtocolHandler>,
                )
                .with_acl(deny_loopback),
            )
            .unwrap();

        let mut c = wait_connect(addr);
        let _ = c.write_all(b"x");
        c.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        let mut buf = [0u8; 8];
        // Accepted socket is dropped before handler; read should see EOF / error.
        let r = c.read(&mut buf);
        assert!(matches!(r, Ok(0) | Err(_)));
        rt.shutdown();
    }

    /// Regression test for issue #343: `Pool::checkout` must hand back the
    /// *same* live connection a prior `adopt`+drop put into the pool —
    /// proven end-to-end via a real dial through a real `Runtime`, not
    /// just the pool's internal bookkeeping. A server-side accept counter
    /// stays at 1 across both the initial dial and the pooled checkout,
    /// and bytes sent through the checked-out handle still round-trip —
    /// showing the reused `ConnHandle` genuinely still points at a live
    /// connection, not a stale one.
    #[test]
    fn pool_checkout_reuses_a_real_live_connection_instead_of_dialing_fresh() {
        struct CountingEcho {
            count: Arc<AtomicUsize>,
        }

        impl ProtocolHandler for CountingEcho {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {
                self.count.fetch_add(1, Ordering::SeqCst);
            }

            fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                    endpoint.send(data);
                    *data = &[];
        });
    }

            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
        }

        /// Stashes its `ConnHandle` (for the pool to adopt) and records
        /// whatever comes back, so a later `pooled.send(...)` issued from
        /// outside this handler's own callbacks can be observed here.
        struct HandleCapturingClient {
            handle_slot: Arc<Mutex<Option<ConnHandle>>>,
            got: Arc<Mutex<Vec<u8>>>,
        }

        impl ProtocolHandler for HandleCapturingClient {
            fn connected(&mut self, endpoint: &mut dyn Endpoint) {
                *self.handle_slot.lock().unwrap() = Some(endpoint.handle());
            }

            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                    self.got.lock().unwrap().extend_from_slice(data);
                    *data = &[];
        });
    }

            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
        }

        let rt = Runtime::start(RuntimeConfig {
            worker_threads: 2,
            ..Default::default()
        })
        .unwrap();

        let accept_count = Arc::new(AtomicUsize::new(0));
        let count2 = Arc::clone(&accept_count);
        let (addr, _) = rt
            .add_tcp_listener(TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), move || {
                Box::new(CountingEcho {
                    count: Arc::clone(&count2),
                }) as Box<dyn ProtocolHandler>
            }))
            .unwrap();

        let pool: Pool<SocketAddr> = Pool::new(PoolConfig::default());

        let handle_slot = Arc::new(Mutex::new(None));
        let got = Arc::new(Mutex::new(Vec::new()));
        let slot2 = Arc::clone(&handle_slot);
        let got2 = Arc::clone(&got);
        rt.connect(TcpConnectorConfig::new(addr, move || {
            Box::new(HandleCapturingClient {
                handle_slot: Arc::clone(&slot2),
                got: Arc::clone(&got2),
            }) as Box<dyn ProtocolHandler>
        }))
        .unwrap();

        let handle = {
            let mut found = None;
            for _ in 0..100 {
                if let Some(h) = handle_slot.lock().unwrap().take() {
                    found = Some(h);
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            found.expect("dial should have connected and captured a ConnHandle")
        };
        assert_eq!(accept_count.load(Ordering::SeqCst), 1);

        // Return the freshly-dialed connection to the pool, then check it
        // back out — this must be the same connection, not a fresh dial.
        drop(pool.adopt(addr, handle));
        let pooled = pool
            .checkout(&addr)
            .expect("expected the just-returned connection to be reusable");
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            1,
            "checkout must reuse the pooled connection, not dial a fresh one"
        );

        // And it must be genuinely live, not just bookkeeping that thinks
        // so: send through the pooled handle and see the echo arrive back
        // on the original client handler.
        pooled.send(b"ping-through-pool".to_vec());
        for _ in 0..100 {
            if got.lock().unwrap().as_slice() == b"ping-through-pool" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(got.lock().unwrap().as_slice(), b"ping-through-pool");

        rt.shutdown();
    }

    /// Diagnostic: Hopf client and Hopf server, both driven through a real
    /// `TcpConnection` over a real socket (not the in-memory buffer relay
    /// tls::record's own loopback tests use) — isolates whether a failure is
    /// in TcpConnection's socket plumbing or in TlsRecordEngine's wire format.
    #[test]
    fn tls_acceptor_from_pem_handshake_over_a_real_socket() {
        let dir = tempfile::Builder::new().prefix("hopf-core-tls-diag-").tempdir().unwrap();
        let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key_pair.serialize_pem()).unwrap();

        let acceptor = acceptor_from_pem(&cert_path, &key_path, &[]).unwrap();
        let connector = connector_from_pem(&cert_path, &[]).unwrap();

        let established = Arc::new(Mutex::new(false));
        let established2 = Arc::clone(&established);
        let rt = Runtime::start(RuntimeConfig { worker_threads: 1, ..Default::default() }).unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(EchoHandler) as Box<dyn ProtocolHandler>
                })
                .with_tls(acceptor),
            )
            .unwrap();

        struct Probe {
            established: Arc<Mutex<bool>>,
            echoed: Arc<Mutex<Vec<u8>>>,
        }
        impl ProtocolHandler for Probe {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &SecurityInfo) {
                *self.established.lock().unwrap() = true;
                endpoint.send(b"ping-through-real-tls-socket");
            }
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                    self.echoed.lock().unwrap().extend_from_slice(data);
                    *data = &[];
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {}
        }

        let echoed = Arc::new(Mutex::new(Vec::new()));
        let echoed2 = Arc::clone(&echoed);
        rt.connect(
            TcpConnectorConfig::new(addr, move || {
                Box::new(Probe { established: Arc::clone(&established2), echoed: Arc::clone(&echoed2) })
                    as Box<dyn ProtocolHandler>
            })
            .with_tls(connector, "localhost"),
        )
        .unwrap();

        for _ in 0..100 {
            if *established.lock().unwrap() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(*established.lock().unwrap(), "Hopf<->Hopf handshake over a real socket must complete");

        for _ in 0..100 {
            if echoed.lock().unwrap().as_slice() == b"ping-through-real-tls-socket" {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(echoed.lock().unwrap().as_slice(), b"ping-through-real-tls-socket");

        rt.shutdown();
    }

    /// A mutual-TLS acceptor built from in-memory credentials: a client
    /// holding a certificate from the trusted CA completes the handshake,
    /// one without is refused.
    #[test]
    fn tls_acceptor_from_credentials_requires_a_trusted_client_certificate() {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let server_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let server = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&server_key, &ca, &ca_key)
            .unwrap();
        let client_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let client = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&client_key, &ca, &ca_key)
            .unwrap();

        let creds = server_credentials_from_pem_bytes(server.pem().as_bytes(), server_key.serialize_pem().as_bytes()).unwrap();
        let acceptor = acceptor_from_credentials_with_client_auth(
            creds,
            &[],
            ClientAuthPolicy::Require,
            &[Bytes::from(ca.der().to_vec())],
        );
        // The connector side still comes from files; only the server's
        // material is in memory here.
        let dir = tempfile::Builder::new().prefix("hopf-core-mtls-").tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let client_cert_path = dir.path().join("client.pem");
        let client_key_path = dir.path().join("client-key.pem");
        std::fs::write(&ca_path, ca.pem()).unwrap();
        std::fs::write(&client_cert_path, client.pem()).unwrap();
        std::fs::write(&client_key_path, client_key.serialize_pem()).unwrap();
        let with_cert = connector_from_pem_with_client_cert(&ca_path, &client_cert_path, &client_key_path, &[]).unwrap();
        let without_cert = connector_from_pem(&ca_path, &[]).unwrap();

        let rt = Runtime::start(RuntimeConfig { worker_threads: 1, ..Default::default() }).unwrap();
        let (addr, _) = rt
            .add_tcp_listener(
                TcpListenerConfig::new("127.0.0.1:0".parse().unwrap(), || {
                    Box::new(EchoHandler) as Box<dyn ProtocolHandler>
                })
                .with_tls(acceptor),
            )
            .unwrap();

        // A TLS 1.3 client sees the handshake as established before the
        // server has judged its certificate, so admission is observed
        // through the echo: only an admitted client gets one.
        #[derive(Default)]
        struct Outcome {
            echoed: bool,
            failed: bool,
            gone: bool,
        }
        struct Probe(Arc<Mutex<Outcome>>);
        impl ProtocolHandler for Probe {
            fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}
            fn security_established(&mut self, endpoint: &mut dyn Endpoint, _info: &SecurityInfo) {
                endpoint.send(b"ping");
            }
            fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut crate::LoopBuf) {
        crate::with_slice(buf, |data| {
                    if !data.is_empty() {
                        self.0.lock().unwrap().echoed = true;
                    }
                    *data = &[];
        });
    }
            fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
                self.0.lock().unwrap().gone = true;
            }
            fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &std::io::Error) {
                self.0.lock().unwrap().failed = true;
            }
        }
        let dial = |connector: SharedTlsConnector| {
            let out = Arc::new(Mutex::new(Outcome::default()));
            let out2 = Arc::clone(&out);
            rt.connect(
                TcpConnectorConfig::new(addr, move || Box::new(Probe(Arc::clone(&out2))) as Box<dyn ProtocolHandler>)
                    .with_tls(connector, "localhost"),
            )
            .unwrap();
            out
        };
        let good = dial(with_cert);
        let bad = dial(without_cert);
        for _ in 0..150 {
            let g = good.lock().unwrap().echoed;
            let b = bad.lock().unwrap();
            if g && (b.failed || b.gone) {
                break;
            }
            drop(b);
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(good.lock().unwrap().echoed, "a client with the CA-issued certificate must be admitted");
        let b = bad.lock().unwrap();
        assert!(!b.echoed, "a client without a certificate must not be admitted");
        assert!(b.failed || b.gone, "the refused handshake must be reported");
        drop(b);
        rt.shutdown();
    }
    }
}
