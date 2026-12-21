// Copyright (C) 2026 Chris Burdess <dog@gnu.org>
//
// quic-interop-runner endpoint for hopf (hq-interop + HTTP/3).

mod env;
mod testcase;

use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

use hopf_core::tls::{CHACHA20_POLY1305_SHA256, KeyLogFile};
use hopf_core::Bytes;
use hopf_core::{Endpoint, HandlerFactory, ProtocolHandler, Runtime, RuntimeConfig};
use hopf_http::{
    listen_h3, Headers, HttpClient, HttpClientSessionHandle, HttpConnectionHandler, HttpLimits,
    HttpResponseHandler, ServerHandler, ServerHandlerFactory, ServerWriter,
};
use hopf_quic::{
    CongestionAlgorithm,
    apply_client_transport_options, apply_server_transport_options, client_config_from_pem_with, connect_quic, hopf_server_config,
    listen_quic, HopfTlsBuildParams, QuicConnectConfig,
    QuicDriverHandle, QuicListenConfig, QuicListenHardening, QuicPreferredAddress, QuicTlsOptions, QuicTransportOptions, QuicVersion,
};

use crate::env::InteropEnv;
use crate::testcase::{TestCase, EXIT_UNSUPPORTED};

const ALPN_HQ: &[u8] = b"hq-interop";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);

fn main() {
    if let Err(e) = run() {
        eprintln!("hopf interop: {e}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    let interop = InteropEnv::from_env();
    let Some(case) = TestCase::from_wire(&interop.test_case) else {
        eprintln!("hopf interop: unknown test case: {}", interop.test_case);
        std::process::exit(EXIT_UNSUPPORTED);
    };
    env::enable_key_log();
    let _qlog = env::enable_qlog_pipeline();

    match interop.role.as_str() {
        "server" => {
            if !case.server_supported() {
                eprintln!("hopf interop server: unsupported test case: {}", interop.test_case);
                std::process::exit(EXIT_UNSUPPORTED);
            }
            if case == TestCase::Http3 {
                run_h3_server(&interop)?;
            } else {
                run_hq_server(&interop, case)?;
            }
        }
        "client" => {
            if !case.client_supported() {
                eprintln!("hopf interop client: unsupported test case: {}", interop.test_case);
                std::process::exit(EXIT_UNSUPPORTED);
            }
            fs::create_dir_all(&interop.downloads)?;
            let ok = if case == TestCase::Http3 {
                run_h3_client(&interop)?
            } else {
                run_hq_client(&interop, case)?
            };
            std::process::exit(if ok { 0 } else { 1 });
        }
        other => {
            eprintln!("hopf interop: unknown ROLE={other}");
            std::process::exit(1);
        }
    }
    Ok(())
}

fn bind_wildcard(port: u16) -> io::Result<SocketAddr> {
    use std::net::UdpSocket;
    let v6: SocketAddr = format!("[::]:{port}").parse().unwrap();
    if let Ok(sock) = UdpSocket::bind(v6) {
        return sock.local_addr();
    }
    UdpSocket::bind(format!("0.0.0.0:{port}"))?.local_addr()
}

/// Transport options for the congestion controller named by
/// `HOPF_CONGESTION` (`cubic`, `newreno` or `bbr3`), for measurements; the
/// library's default when it is unset or empty.
fn congestion_options() -> io::Result<Option<QuicTransportOptions>> {
    let Some(name) = std::env::var("HOPF_CONGESTION").ok().filter(|name| !name.is_empty()) else {
        return Ok(None);
    };
    let algorithm: CongestionAlgorithm =
        name.parse().map_err(|why: String| io::Error::new(io::ErrorKind::InvalidInput, why))?;
    Ok(Some(QuicTransportOptions::new().congestion_control(algorithm)))
}

fn build_server(
    interop: &InteropEnv,
    case: TestCase,
) -> io::Result<Arc<hopf_quic::QuicServerConfig>> {
    let mut tls = QuicTlsOptions::default();
    if case == TestCase::Zerortt {
        tls = tls.with_early_data();
    }
    let mut params = HopfTlsBuildParams::server(
        load_server_creds(interop)?,
        vec![Bytes::from_static(ALPN_HQ)],
    )
    .with_tls(tls);
    if case == TestCase::Chacha20 {
        params = params.with_cipher_suites(vec![CHACHA20_POLY1305_SHA256]);
    }
    if case == TestCase::Transfer {
        params = params.without_certificate_compression();
    }
    if let Ok(Some(log)) = KeyLogFile::from_environment() {
        params = params.with_key_log(Some(log));
    }
    let mut server = hopf_server_config(params);
    let versions = match case {
        TestCase::V2 => vec![QuicVersion::V2, QuicVersion::V1],
        _ => vec![QuicVersion::V1, QuicVersion::V2],
    };
    Arc::make_mut(&mut server).versions(&versions);
    if let Some(options) = congestion_options()? {
        apply_server_transport_options(&mut server, &options)?;
    }
    if case == TestCase::Transfer {
        apply_server_transport_options(
            &mut server,
            &QuicTransportOptions::new()
                .receive_window(1024 * 1024)
                .stream_receive_window(256 * 1024),
        )?;
    }
    Ok(server)
}

fn build_client(
    interop: &InteropEnv,
    case: TestCase,
) -> io::Result<Arc<hopf_quic::QuicClientConfig>> {
    let mut tls = QuicTlsOptions::default();
    if case == TestCase::Zerortt {
        tls = tls.with_early_data();
    }
    if case == TestCase::Transfer || case == TestCase::Multiconnect {
        tls = tls.with_kx_policy(hopf_core::crypto::kx_policy::KxPolicy::classical_only());
    }
    let certs = fs::read(interop.ca_file())?;
    let anchors = hopf_core::pem::parse_certs(&certs);
    let mut trust = hopf_core::crypto::trust::TrustStore::new();
    for c in anchors {
        trust.add_anchor(Bytes::from(c));
    }
    let params = HopfTlsBuildParams {
        alpn: vec![Bytes::from_static(ALPN_HQ)],
        kx_policy: tls.kx_policy.clone(),
        server_name: None,
        trust_store: Some(trust),
        server: None,
        local_transport_parameters: None,
        tls,
        ticket_store: Some(hopf_core::tls::ClientTicketStore::shared()),
        ticket_key: None,
        anti_replay: None,
        key_log: KeyLogFile::from_environment()
            .ok()
            .flatten()
            .map(|k| k as Arc<dyn hopf_core::tls::KeyLog>),
        cipher_suites: if case == TestCase::Chacha20 {
            Some(vec![CHACHA20_POLY1305_SHA256])
        } else {
            None
        },
        certificate_compression: true,
    };
    let mut client = hopf_quic::hopf_client_config(params);
    let versions = match case {
        TestCase::V2 => vec![QuicVersion::V1, QuicVersion::V2],
        _ => vec![QuicVersion::V1, QuicVersion::V2],
    };
    Arc::make_mut(&mut client).versions(&versions);
    if let Some(options) = congestion_options()? {
        apply_client_transport_options(&mut client, &options)?;
    }
    // The case is the client's to drive: it updates its keys early in the
    // download, and the server has to follow.
    if case == TestCase::KeyUpdate {
        apply_client_transport_options(&mut client, &QuicTransportOptions::new().key_update_interval(20))?;
    }
    Ok(client)
}

fn listen_hardening(case: TestCase) -> QuicListenHardening {
    let mut h = QuicListenHardening::permissive();
    if case == TestCase::Retry {
        h = h.require_address_validation(true);
    }
    if case == TestCase::ConnectionMigration {
        h = h.migration(true);
    }
    h
}

/// The port of the preferred address offered in the migration test.
const PREFERRED_PORT: u16 = 4443;

/// This server's own addresses, by the names the runner gives them
/// (`server4` and `server6`). Outside the runner there are none.
fn preferred_addresses() -> Vec<SocketAddr> {
    ["server4", "server6"]
        .iter()
        .filter_map(|host| (*host, PREFERRED_PORT).to_socket_addrs().ok()?.next())
        .collect()
}

fn run_hq_server(interop: &InteropEnv, case: TestCase) -> io::Result<()> {
    let www = Arc::new(interop.www.clone());
    let factory: HandlerFactory = Arc::new({
        let www = Arc::clone(&www);
        move || Box::new(HqServerStream::new(Arc::clone(&www))) as Box<dyn ProtocolHandler>
    });
    let server = build_server(interop, case)?;
    let addr = bind_wildcard(interop.port)?;
    eprintln!("hopf interop server listening on {addr} case {}", interop.test_case);
    let mut cfg = QuicListenConfig::new(addr, server, factory).with_hardening(listen_hardening(case));
    if case == TestCase::ConnectionMigration {
        for address in preferred_addresses() {
            eprintln!("hopf interop server offering preferred address {address}");
            cfg = cfg.with_preferred_address(QuicPreferredAddress::new(address));
        }
    }
    let handle = listen_quic(cfg)?;
    loop {
        thread::sleep(Duration::from_secs(3600));
        if !handle.is_active() {
            break;
        }
    }
    Ok(())
}

fn build_h3_server(interop: &InteropEnv) -> io::Result<Arc<hopf_quic::QuicServerConfig>> {
    // The credentials every case loads: the runner's key is SEC1, which the
    // PEM loader of the configuration helpers does not take.
    let mut params = HopfTlsBuildParams::server(load_server_creds(interop)?, vec![Bytes::from_static(hopf_quic::ALPN_H3)])
        .with_tls(QuicTlsOptions::default());
    if let Ok(Some(log)) = KeyLogFile::from_environment() {
        params = params.with_key_log(Some(log));
    }
    Ok(hopf_server_config(params))
}

fn run_h3_server(interop: &InteropEnv) -> io::Result<()> {
    let server = build_h3_server(interop)?;
    let www = interop.www.clone();
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(WwwFactory { www });
    let addr = bind_wildcard(interop.port)?;
    eprintln!("hopf interop HTTP/3 server on {addr}");
    let _handle = listen_h3(addr, server, factory, HttpLimits::default())?;
    loop {
        thread::sleep(Duration::from_secs(3600));
    }
}

struct WwwFactory {
    www: PathBuf,
}

impl ServerHandlerFactory for WwwFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(WwwHandler {
            www: self.www.clone(),
            path: None,
        })
    }
}

struct WwwHandler {
    www: PathBuf,
    path: Option<PathBuf>,
}

impl ServerHandler for WwwHandler {
    fn headers(&mut self, _response: &mut dyn ServerWriter, headers: &Headers) {
        if let Some(p) = headers.path() {
            self.path = resolve_www(&self.www, p);
        }
    }

    fn request_body_content(&mut self, _response: &mut dyn ServerWriter, _chunk: &[u8]) {}

    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        let Some(file) = self.path.take().and_then(|p| fs::read(&p).ok()) else {
            let mut h = Headers::new();
            h.status(404);
            response.headers(h);
            response.end_message();
            return;
        };
        let mut h = Headers::new();
        h.status(200);
        h.set("Content-Length", file.len().to_string());
        response.headers(h);
        hopf_http::write_body(response, hopf_core::Bytes::from(file));
    }
}

fn run_hq_client(interop: &InteropEnv, case: TestCase) -> io::Result<bool> {
    await_simulator();
    let urls = parse_requests(&interop.requests)?;
    if urls.is_empty() {
        return Ok(true);
    }
    if case == TestCase::Multiconnect {
        let mut ok = true;
        for url in urls {
            // A configuration each, so that every handshake is a full one.
            let client = build_client(interop, case)?;
            if !download_hq_batch(interop, client, &[url], false)? {
                ok = false;
            }
        }
        return Ok(ok);
    }
    // Session tickets and address validation tokens live in the
    // configuration: a later connection resumes only if it shares it.
    let client = build_client(interop, case)?;
    if case == TestCase::Resumption || case == TestCase::Zerortt {
        let (first, rest) = urls.split_first().unwrap();
        if !download_hq_batch(interop, Arc::clone(&client), std::slice::from_ref(first), false)? {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(200));
        return download_hq_batch(interop, client, rest, false);
    }
    download_hq_batch(interop, client, &urls, case == TestCase::ConnectionMigration)
}

fn download_hq_batch(
    interop: &InteropEnv,
    client: Arc<hopf_quic::QuicClientConfig>,
    urls: &[RequestUrl],
    migrate: bool,
) -> io::Result<bool> {
    let tracker = Arc::new(Mutex::new(DownloadTracker::new(urls.len())));
    let first = &urls[0];
    let addr = format!("{}:{}", first.host, first.port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "could not resolve server"))?;
    let server_name = first.host.clone();
    let pending = Arc::new(Mutex::new(urls.to_vec()));
    let downloads = interop.downloads.clone();
    let pending2 = Arc::clone(&pending);
    let tracker2 = Arc::clone(&tracker);
    let factory: HandlerFactory = Arc::new(move || {
        Box::new(HqClientStream {
            pending: Arc::clone(&pending2),
            tracker: Arc::clone(&tracker2),
            downloads: downloads.clone(),
            state: ClientStreamState::NeedRequest,
        }) as Box<dyn ProtocolHandler>
    });
    let handle = connect_quic(QuicConnectConfig::new(addr, client, server_name, factory))?;
    for _ in urls.iter().skip(1) {
        let pending3 = Arc::clone(&pending);
        let tracker3 = Arc::clone(&tracker);
        let downloads = interop.downloads.clone();
        handle.open_bi(Arc::new(move || {
            Box::new(HqClientStream {
                pending: Arc::clone(&pending3),
                tracker: Arc::clone(&tracker3),
                downloads: downloads.clone(),
                state: ClientStreamState::NeedRequest,
            }) as Box<dyn ProtocolHandler>
        }))?;
    }
    let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
    let mut migration = migrate.then(|| migrate_to_new_port(&handle, addr)).transpose()?;
    while std::time::Instant::now() < deadline {
        // Too early, or while the move to a preferred address is being
        // validated, it is refused: ask again.
        if let Some(result) = migration.as_ref().and_then(|rx| rx.try_recv().ok()) {
            migration = match result {
                Err(e) if matches!(e.kind(), io::ErrorKind::NotConnected | io::ErrorKind::ResourceBusy) => {
                    Some(migrate_to_new_port(&handle, addr)?)
                }
                result => {
                    eprintln!("hopf interop client migration: {result:?}");
                    None
                }
            };
        }
        if tracker.lock().unwrap().done() {
            handle.shutdown();
            return Ok(tracker.lock().unwrap().success());
        }
        thread::sleep(Duration::from_millis(20));
    }
    handle.shutdown();
    Ok(false)
}

/// Ask for the client's connection to `server` to move to another port; the
/// outcome arrives on the channel.
fn migrate_to_new_port(
    handle: &QuicDriverHandle,
    server: SocketAddr,
) -> io::Result<mpsc::Receiver<io::Result<SocketAddr>>> {
    let ip: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let (tx, rx) = mpsc::channel();
    handle.migrate(SocketAddr::new(ip, 0), move |result| {
        let _ = tx.send(result);
    })?;
    Ok(rx)
}

fn run_h3_client(interop: &InteropEnv) -> io::Result<bool> {
    await_simulator();
    let urls = parse_requests(&interop.requests)?;
    let Some(first) = urls.first().cloned() else {
        return Ok(true);
    };
    let rt = Arc::new(Runtime::start(RuntimeConfig::default())?);
    let client = client_config_from_pem_with(
        &interop.ca_file(),
        &[hopf_quic::ALPN_H3],
        QuicTlsOptions::default(),
    )?;
    let tracker = Arc::new(Mutex::new(DownloadTracker::new(urls.len())));
    let connection = H3Connection {
        urls,
        downloads: interop.downloads.clone(),
        tracker: Arc::clone(&tracker),
    };
    // One connection carries every request: the runner counts handshakes.
    HttpClient::new(first.host, first.port)
        .quic_client_config(client)
        .h3_prior_knowledge(true)
        .connect(&rt, Box::new(connection))?;
    let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
    while std::time::Instant::now() < deadline {
        if tracker.lock().unwrap().done() {
            return Ok(tracker.lock().unwrap().success());
        }
        thread::sleep(Duration::from_millis(20));
    }
    Ok(false)
}

struct H3Connection {
    urls: Vec<RequestUrl>,
    downloads: PathBuf,
    tracker: Arc<Mutex<DownloadTracker>>,
}

impl HttpConnectionHandler for H3Connection {
    fn on_connected(&mut self, session: &mut HttpClientSessionHandle) {
        H3Queue {
            session: session.clone(),
            urls: std::mem::take(&mut self.urls).into_iter(),
            downloads: self.downloads.clone(),
            tracker: Arc::clone(&self.tracker),
        }
        .fetch_next();
    }

    fn on_error(&mut self, err: &io::Error) {
        eprintln!("hopf interop client: {err}");
        self.tracker.lock().unwrap().abort();
    }
}

/// The files still to fetch over an HTTP/3 connection.
struct H3Queue {
    session: HttpClientSessionHandle,
    urls: std::vec::IntoIter<RequestUrl>,
    downloads: PathBuf,
    tracker: Arc<Mutex<DownloadTracker>>,
}

impl H3Queue {
    /// Request the next file, if any is left.
    fn fetch_next(mut self) {
        let Some(url) = self.urls.next() else {
            return;
        };
        let mut request = self.session.get(&url.path);
        let tracker = Arc::clone(&self.tracker);
        let download = H3Download {
            path: self.downloads.join(&url.file_name),
            file: None,
            queue: Some(self),
        };
        if let Err(e) = request.send(Box::new(download)) {
            eprintln!("hopf interop client: {}: {e}", url.path);
            tracker.lock().unwrap().abort();
        }
    }
}

/// One response being saved, holding the queue until it is complete.
struct H3Download {
    path: PathBuf,
    file: Option<File>,
    queue: Option<H3Queue>,
}

impl H3Download {
    fn mark_failed(&self) {
        if let Some(queue) = &self.queue {
            queue.tracker.lock().unwrap().mark_failed();
        }
    }
}

impl HttpResponseHandler for H3Download {
    fn ok(&mut self, _status: u16) {
        // A file that cannot be created is counted when the response ends.
        self.file = File::create(&self.path).ok();
    }

    fn error(&mut self, status: u16) {
        eprintln!("hopf interop client: {}: status {status}", self.path.display());
        self.mark_failed();
    }

    fn header(&mut self, _name: &str, _value: &str) {}

    fn response_body_content(&mut self, data: &[u8]) {
        if let Some(file) = &mut self.file {
            if file.write_all(data).is_err() {
                self.mark_failed();
            }
        }
    }

    fn close(&mut self) {
        let Some(queue) = self.queue.take() else {
            return;
        };
        drop(self.file.take());
        queue.tracker.lock().unwrap().finish(self.path.clone());
        queue.fetch_next();
    }

    fn failed(&mut self, err: io::Error) {
        eprintln!("hopf interop client: {}: {err}", self.path.display());
        if let Some(queue) = self.queue.take() {
            queue.tracker.lock().unwrap().abort();
        }
    }
}

fn await_simulator() {
    let Some(target) = std::env::var("INTEROP_WAIT_FOR").ok().filter(|s| !s.is_empty()) else {
        return;
    };
    let Some((host, port)) = target.rsplit_once(':') else {
        return;
    };
    let port: u16 = port.parse().unwrap_or(57832);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect((host, port)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RequestUrl {
    host: String,
    port: u16,
    path: String,
    file_name: String,
}

fn parse_requests(raw: &[String]) -> io::Result<Vec<RequestUrl>> {
    raw.iter().map(|u| parse_url(u)).collect()
}

fn parse_url(raw: &str) -> io::Result<RequestUrl> {
    let url = url::Url::parse(raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let host = url.host_str().unwrap_or("server").to_string();
    let port = url.port().unwrap_or(443);
    let path = url.path().to_string();
    let file_name = Path::new(path.trim_start_matches('/'))
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download")
        .to_string();
    Ok(RequestUrl {
        host,
        port,
        path,
        file_name,
    })
}

fn load_server_creds(interop: &InteropEnv) -> io::Result<hopf_core::tls::ServerCredentials> {
    let certs = hopf_core::pem::parse_certs(&fs::read(interop.cert_file())?);
    let pem = fs::read(interop.key_file())?;
    let key = hopf_core::pem::parse_pkcs8_keys(&pem).pop().or_else(|| {
        let blocks = hopf_core::pem::parse_pem_blocks(&pem);
        pkcs8_from_sec1(&blocks.iter().find(|b| b.label == "EC PRIVATE KEY")?.der)
    });
    let Some(key) = key else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no private key"));
    };
    Ok(hopf_core::tls::ServerCredentials {
        cert_chain: certs.into_iter().map(Bytes::from).collect(),
        signing_key_pkcs8: Bytes::from(key),
    })
}

/// Rewrap a SEC1 P-256 `ECPrivateKey` (RFC 5915), the form the runner's
/// certificate script writes, as PKCS#8 (RFC 5208), the form the TLS stack
/// loads. The curve moves to the outer algorithm identifier.
fn pkcs8_from_sec1(sec1: &[u8]) -> Option<Vec<u8>> {
    /// `[0] { OID prime256v1 }`
    const CURVE: &[u8] = &[0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    /// `version 0`, then `SEQUENCE { OID ecPublicKey, OID prime256v1 }`
    const ALGORITHM: &[u8] = &[
        0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
        0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    // A P-256 key is under 128 octets, so both its lengths are one octet.
    let [0x30, length, body @ ..] = sec1 else {
        return None;
    };
    if usize::from(*length) != body.len() || *length >= 0x80 {
        return None;
    }
    let at = body.windows(CURVE.len()).position(|w| w == CURVE)?;
    let inner = [&body[..at], &body[at + CURVE.len()..]].concat();
    let key = [&[0x30, inner.len() as u8][..], &inner].concat();
    let octets = [&[0x04, u8::try_from(key.len()).ok()?][..], &key].concat();
    let info = [ALGORITHM, &octets].concat();
    // Over 127 octets the length takes two.
    let length = u8::try_from(info.len()).ok()?;
    let header: &[u8] = if length < 0x80 { &[0x30, length] } else { &[0x30, 0x81, length] };
    Some([header, &info].concat())
}

fn resolve_www(www: &Path, target: &str) -> Option<PathBuf> {
    let path = Path::new(target.trim_start_matches('/'));
    let mut out = www.to_path_buf();
    for c in path.components() {
        match c {
            Component::Normal(p) => out.push(p),
            Component::ParentDir => {
                out.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    if out.starts_with(www) && out.is_file() {
        Some(out)
    } else {
        None
    }
}

struct HqServerStream {
    www: Arc<PathBuf>,
    buf: Vec<u8>,
    sent: bool,
}

impl HqServerStream {
    fn new(www: Arc<PathBuf>) -> Self {
        Self {
            www,
            buf: Vec::new(),
            sent: false,
        }
    }
}

impl ProtocolHandler for HqServerStream {
    fn connected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {}

    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {}

    fn receive(&mut self, endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            self.buf.extend_from_slice(data);
            *data = &[];
            if self.sent {
                return;
            }
            if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[..pos]).to_string();
                self.buf.clear();
                let path = line.strip_prefix("GET ").and_then(|s| s.split_whitespace().next());
                if let Some(p) = path {
                    if let Some(file) = resolve_www(&self.www, p) {
                        if let Ok(bytes) = fs::read(&file) {
                            endpoint.send(&bytes);
                        }
                    }
                }
                endpoint.close();
                self.sent = true;
            }
        });
    }
}

struct HqClientStream {
    pending: Arc<Mutex<Vec<RequestUrl>>>,
    tracker: Arc<Mutex<DownloadTracker>>,
    downloads: PathBuf,
    state: ClientStreamState,
}

enum ClientStreamState {
    NeedRequest,
    Receiving { path: PathBuf, file: File },
    Done,
}

impl ProtocolHandler for HqClientStream {
    fn connected(&mut self, endpoint: &mut dyn Endpoint) {
        if !matches!(self.state, ClientStreamState::NeedRequest) {
            return;
        }
        let url = self.pending.lock().unwrap().pop();
        let Some(url) = url else {
            self.state = ClientStreamState::Done;
            return;
        };
        let req = format!("GET {}\r\n", url.path);
        endpoint.send(req.as_bytes());
        // The request is complete. The server grants another stream only
        // once this one has finished in both directions.
        endpoint.close();
        let path = self.downloads.join(&url.file_name);
        let file = File::create(&path).expect("create download");
        self.state = ClientStreamState::Receiving { path, file };
    }

    fn receive(&mut self, _endpoint: &mut dyn Endpoint, buf: &mut hopf_core::LoopBuf) {
        hopf_core::with_slice(buf, |data| {
            if let ClientStreamState::Receiving { file, .. } = &mut self.state {
                if !data.is_empty() {
                    file.write_all(data).ok();
                    *data = &[];
                }
            }
        });
    }

    fn disconnected(&mut self, _endpoint: &mut dyn Endpoint) {
        if let ClientStreamState::Receiving { path, .. } = &self.state {
            let path = path.clone();
            self.state = ClientStreamState::Done;
            self.tracker.lock().unwrap().finish(path);
        }
    }

    fn error(&mut self, _endpoint: &mut dyn Endpoint, _err: &io::Error) {
        self.tracker.lock().unwrap().mark_failed();
    }
}

struct DownloadTracker {
    remaining: usize,
    failed: bool,
}

impl DownloadTracker {
    fn new(n: usize) -> Self {
        Self {
            remaining: n,
            failed: false,
        }
    }
    fn finish(&mut self, path: PathBuf) {
        if !path.is_file() {
            self.failed = true;
        }
        self.remaining = self.remaining.saturating_sub(1);
    }
    fn done(&self) -> bool {
        self.remaining == 0
    }
    fn success(&self) -> bool {
        !self.failed
    }

    fn mark_failed(&mut self) {
        self.failed = true;
    }

    /// Nothing more will arrive.
    fn abort(&mut self) {
        self.failed = true;
        self.remaining = 0;
    }
}

#[cfg(all(test, feature = "integration"))]
mod tests {
    use super::*;
    use hopf_quic::server_config_from_pem_with;
    use std::collections::HashSet;

    /// Answers like [`WwwHandler`], noting the address each request came from.
    struct Recorded {
        inner: Box<dyn ServerHandler>,
        clients: Arc<Mutex<HashSet<String>>>,
    }

    impl ServerHandler for Recorded {
        fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
            let client = format!("{:?}", response.connection_info().remote_addr());
            self.clients.lock().unwrap().insert(client);
            self.inner.headers(response, headers);
        }

        fn request_body_content(&mut self, response: &mut dyn ServerWriter, chunk: &[u8]) {
            self.inner.request_body_content(response, chunk);
        }

        fn request_complete(&mut self, response: &mut dyn ServerWriter) {
            self.inner.request_complete(response);
        }
    }

    struct RecordedFactory {
        inner: WwwFactory,
        clients: Arc<Mutex<HashSet<String>>>,
    }

    impl ServerHandlerFactory for RecordedFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Recorded {
                inner: self.inner.create_handler(),
                clients: Arc::clone(&self.clients),
            })
        }
    }

    #[test]
    fn http3_client_fetches_every_file_over_one_connection() {
        let dir = std::env::temp_dir().join(format!("hopf-interop-h3-{}", std::process::id()));
        let (www, downloads) = (dir.join("www"), dir.join("downloads"));
        fs::create_dir_all(&www).unwrap();
        fs::create_dir_all(&downloads).unwrap();
        let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        fs::write(dir.join("cert.pem"), pair.cert.pem()).unwrap();
        fs::write(dir.join("ca.pem"), pair.cert.pem()).unwrap();
        fs::write(dir.join("priv.key"), pair.key_pair.serialize_pem()).unwrap();
        // The sizes the runner's http3 case uses.
        let files: Vec<(&str, Vec<u8>)> = [("small", 5_000), ("medium", 10_000), ("large", 500_000)]
            .into_iter()
            .map(|(name, len)| (name, (0..len).map(|i| (i * 31 % 251) as u8).collect()))
            .collect();
        for (name, data) in &files {
            fs::write(www.join(name), data).unwrap();
        }

        let server = server_config_from_pem_with(
            &dir.join("cert.pem"),
            &dir.join("priv.key"),
            &[hopf_quic::ALPN_H3],
            QuicTlsOptions::default(),
        )
        .unwrap();
        let clients = Arc::new(Mutex::new(HashSet::new()));
        let factory: Arc<dyn ServerHandlerFactory> = Arc::new(RecordedFactory {
            inner: WwwFactory { www: www.clone() },
            clients: Arc::clone(&clients),
        });
        let addr = bind_wildcard(0).unwrap();
        let listener = listen_h3(addr, server, factory, HttpLimits::default()).unwrap();
        let interop = InteropEnv {
            role: "client".to_string(),
            test_case: "http3".to_string(),
            requests: files
                .iter()
                .map(|(name, _)| format!("https://localhost:{}/{name}", addr.port()))
                .collect(),
            www,
            downloads: downloads.clone(),
            certs: dir.clone(),
            port: addr.port(),
        };

        assert!(run_h3_client(&interop).unwrap(), "the client reported failure");
        for (name, data) in &files {
            let got = fs::read(downloads.join(name)).unwrap_or_default();
            assert_eq!(got.len(), data.len(), "{name}");
            assert!(&got == data, "{name} differs");
        }
        assert_eq!(clients.lock().unwrap().len(), 1, "one connection for all of them");
        listener.shutdown();
        fs::remove_dir_all(&dir).ok();
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    /// The runner's `certs.sh` makes the server key with
    /// `openssl ecparam -genkey`, which writes SEC1 ("EC PRIVATE KEY"), not
    /// PKCS#8.
    #[test]
    fn loads_the_server_key_the_runner_generates() {
        let dir = std::env::temp_dir().join(format!("hopf-interop-key-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let openssl = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"])
            .args(["-subj", "/CN=server", "-days", "1", "-keyout", "pkcs8.key", "-out", "cert.pem"])
            .current_dir(&dir)
            .output()
            .expect("openssl");
        assert!(openssl.status.success(), "{openssl:?}");
        let openssl = std::process::Command::new("openssl")
            .args(["ecparam", "-name", "prime256v1", "-genkey", "-out", "priv.key"])
            .current_dir(&dir)
            .output()
            .expect("openssl");
        assert!(openssl.status.success(), "{openssl:?}");
        let mut interop = InteropEnv::from_env();
        interop.certs = dir.clone();
        let creds = load_server_creds(&interop);
        fs::remove_dir_all(&dir).unwrap();
        let creds = creds.expect("credentials");
        hopf_core::crypto::signature::EcdsaP256PrivateKey::from_pkcs8(&creds.signing_key_pkcs8)
            .expect("a key that can sign");
    }

    /// The HTTP/3 case reads the same key the other cases do.
    #[test]
    fn the_http3_server_loads_the_server_key_the_runner_generates() {
        let dir = std::env::temp_dir().join(format!("hopf-interop-h3-key-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let openssl = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"])
            .args(["-subj", "/CN=server", "-days", "1", "-keyout", "pkcs8.key", "-out", "cert.pem"])
            .current_dir(&dir)
            .output()
            .expect("openssl");
        assert!(openssl.status.success(), "{openssl:?}");
        let openssl = std::process::Command::new("openssl")
            .args(["ecparam", "-name", "prime256v1", "-genkey", "-out", "priv.key"])
            .current_dir(&dir)
            .output()
            .expect("openssl");
        assert!(openssl.status.success(), "{openssl:?}");
        let mut interop = InteropEnv::from_env();
        interop.certs = dir.clone();
        let server = build_h3_server(&interop);
        fs::remove_dir_all(&dir).unwrap();
        server.expect("a server configuration");
    }
}
