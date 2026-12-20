// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Answers every request with 13 bytes of plain text over TLS: HTTP/1.1 and
//! HTTP/2 (by ALPN), or HTTP/3 with `--mode=h3`.
//!
//! `hopf-bench-server --port=N --cert=PEM --key=PEM [--mode=tls|h3 [--threads=N]]`

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use hopf_core::{acceptor_from_pem, Bytes, Runtime, RuntimeConfig};
use hopf_http::{
    h3::listen_h3, write_body, Headers, HttpLimits, HttpServer, ServerHandler, ServerHandlerFactory,
    ServerWriter,
};
use hopf_quic::{apply_server_transport_options, server_config_from_pem, QuicTransportOptions, ALPN_H3};

const BODY: &[u8] = b"Hello, World!";

struct Hello;

impl ServerHandler for Hello {
    fn headers(&mut self, response: &mut dyn ServerWriter, _headers: &Headers) {
        let mut headers = Headers::new();
        headers.status(200);
        headers.set("content-type", "text/plain");
        headers.set("content-length", BODY.len().to_string());
        response.headers(headers);
        write_body(response, Bytes::from_static(BODY));
    }

    fn request_complete(&mut self, _response: &mut dyn ServerWriter) {}
}

struct Factory;

impl ServerHandlerFactory for Factory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(Hello)
    }
}

fn main() -> io::Result<()> {
    let options: HashMap<String, String> = std::env::args()
        .skip(1)
        .filter_map(|a| {
            a.strip_prefix("--")
                .and_then(|a| a.split_once('='))
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect();
    let option = |name: &str| {
        options
            .get(name)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("missing --{name}")))
    };
    let address: SocketAddr = format!("127.0.0.1:{}", option("port")?)
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let (cert, key) = (Path::new(option("cert")?), Path::new(option("key")?));
    let factory: Arc<dyn ServerHandlerFactory> = Arc::new(Factory);

    // Both are kept until the process is killed.
    let (_quic, _runtime) = if options.get("mode").is_some_and(|m| m == "h3") {
        let mut config = server_config_from_pem(cert, key, &[ALPN_H3])?;
        if let Some(threads) = options.get("threads").and_then(|n| n.parse().ok()) {
            apply_server_transport_options(&mut config, &QuicTransportOptions::new().server_threads(threads))?;
        }
        (Some(listen_h3(address, config, factory, HttpLimits::default())?), None)
    } else {
        let runtime = Runtime::start(RuntimeConfig::default())?;
        let acceptor = acceptor_from_pem(cert, key, &[b"h2", b"http/1.1"])?;
        HttpServer::new().tls(acceptor).bind(&runtime, address, factory)?;
        eprintln!("{} workers", runtime.worker_count());
        (None, Some(runtime))
    };
    loop {
        std::thread::park();
    }
}
