// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! QUIC transport for Hopf (in-tree RFC 9000 transport + mio UDP).
//!
//! HTTP/3 codecs live in `hopf_http` (feature `h3`), not here.
//! Each bidirectional QUIC stream is exposed as a [`QuicStreamEndpoint`]
//! implementing [`hopf_core::Endpoint`].

#![warn(missing_docs)]

mod config;
mod crypto;
mod driver;
mod transport;
mod error;
mod hooks;
mod idmap;
mod qlog;
mod qlog_events;
mod qlog_frames;
mod qlog_json;
mod qlog_transport;
mod path;
mod runtime_ext;
mod stream;
mod token_store;
mod udp;
mod waker;

pub use crypto::{
    hopf_client_config, hopf_server_config, try_hopf_client_config, try_hopf_server_config, HopfHandshakeData,
    HopfQuicTlsConfig, HopfTlsBuildParams,
};
pub use transport::recovery::CongestionAlgorithm;
pub use config::{
    apply_client_transport_options, apply_listen_hardening, apply_server_quic_lb,
    apply_server_transport_options,
    client_config_for_certified_pem, client_config_for_certified_pem_with,
    client_config_for_pem_bytes, client_config_for_pem_bytes_hopf,
    client_config_for_pem_bytes_with, client_config_for_pem_bytes_with_hopf, client_config_from_pem,
    client_config_from_pem_with, client_config_public_trust, client_config_public_trust_with,
    server_config_from_pem, server_config_from_pem_with, server_config_from_tls_builder, server_config_from_tls_builder_with,
    server_config_self_signed, server_config_self_signed_hopf, server_config_self_signed_with,
    server_config_self_signed_with_hopf, QuicClientConfig, QuicConnectConfig,
    QuicListenConfig, QuicListenHardening, QuicPreferredAddress, QuicListenHooksConfig, QuicServerConfig, QuicTlsOptions, QuicVersion,
    QuicTransportOptions,
};
pub use transport::quic_lb::{
    ConnectionIdGenerator, QuicLbConfig, QuicLbError, QuicLbGenerator, RandomConnectionIdGenerator,
};
pub use driver::{
    connect_quic, connect_quic_hooks, connect_quic_hooks_with_path, connect_quic_with_path,
    listen_quic, listen_quic_hooks, listen_quic_hooks_with_path, listen_quic_with_path,
    QuicDriverHandle,
};
pub use error::{
    connection_close_error, datagram_send_error, stream_stopped_error, QuicConnectionCloseError,
    QuicDatagramSendError, QuicStreamStoppedError,
};
pub use hooks::{ConnectionFactory, DatagramDecode, QuicConnApi, QuicConnection, StreamKey};
pub use qlog::{NopQlogSink, QlogSink, QlogSinkFactory, TelemetryQlogSink};
pub use qlog_json::QlogJson;
pub use path::QuicDatagramPath;
pub use runtime_ext::RuntimeQuicExt;
pub use stream::QuicStreamEndpoint;
pub use transport::types::StreamId;
pub use token_store::{MemoryTokenStore, TokenStore};
pub use hopf_core::VERSION;

/// ALPN protocol identifier for HTTP/3.
pub const ALPN_H3: &[u8] = b"h3";
