// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Hopf HTTP: Stream-first codecs for bind and dial.
//!
//! Applications program against [`HttpStream`] + server / client handlers.
//! H1 (and later H2/H3) adapt transport [`hopf_core::Endpoint`]s into Streams.
//! Neither role is privileged — listen and dial are equal birth paths.
//!
//! For dialling by hostname with DNS resolution and timeouts, see [`client`].

#![warn(missing_docs)]

pub mod auth;
pub mod caching;
pub mod capsule;
pub mod client;
pub mod content_coding;
pub mod context_id;
pub mod h1;
pub mod h2;
pub mod priority;
pub mod server;
#[cfg(feature = "h3")]
pub mod h3;
pub mod stream;

mod dispatch;

#[cfg(all(test, feature = "integration"))]
mod integration;

mod error;
mod fasthash;
mod headers;
mod limits;
mod pseudo_headers;
mod status;
mod tunnel;
mod utils;
mod varint;
mod version;

pub use auth::{
    build_digest_authorization, parse_basic_authorization, DigestAlgorithm, BasicAuthConfig, BasicAuthFactory,
    BearerAuthFactory, DigestAuthConfig, DigestAuthFactory,
};
pub use client::{
    connect_http, connect_http2_upgrade, connect_http2_upgrade_unix, connect_http_unix,
    connect_https, parse_alt_svc_h3, AltSvcCache, AltSvcEntry, AltSvcH3Entry, DialSettings, HttpClient,
    HttpClientConnection, HttpClientError, HttpClientSessionConfig, HttpClientSessionHandle,
    HttpClientTimeouts, HttpConnectionHandler, HttpRequest, HttpResponseHandler, RedirectPolicy,
};
#[cfg(feature = "h3")]
pub use client::{
    connect_auto, connect_auto_unix, connect_h3_by_name, H3DialSettings, H3Discovery,
    HttpFallback,
};
pub use caching::{
    evaluate_preconditions, parse_entity_tag_list, CacheControl, EntityTag, EntityTagList,
    Precondition, Validators,
};
pub use server::{
    CompressibleFn, ConditionalServerFactory, ContentEncodingServerFactory, HstsPolicy,
    HstsServerFactory, HttpServer, ServerContentEncodingPolicy,
};
pub use dispatch::AlpnHttpEndpoint;
pub use error::{HttpError, HttpResult};
pub use h1::{
    H1ClientCodec, H1Endpoint, H1ServerCodec,
};
pub use h2::CleartextHttpEndpoint;
pub use h2::H2Endpoint;
pub use h2::H2cUpgradeClientEndpoint;
pub use capsule::{
    capsule_protocol_enabled, Capsule, CapsuleParser, CAPSULE_DATAGRAM, CAPSULE_PROTOCOL_HEADER,
};
#[cfg(feature = "h3")]
pub use h3::{
    connect_h3, decode_http3_datagram, encode_http3_datagram, listen_h3,
    peer_accepts_h3_datagram, send_http3_datagram,
    H3ClientConnection, H3ServerConnection, H3_CLOSED_CRITICAL_STREAM, H3_CONNECT_ERROR,
    H3_DATAGRAM_ERROR, H3_EXCESSIVE_LOAD, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED,
    H3_GENERAL_PROTOCOL_ERROR, H3_ID_ERROR, H3_INTERNAL_ERROR, H3_MESSAGE_ERROR,
    H3_MISSING_SETTINGS, H3_NO_ERROR, H3_REQUEST_CANCELLED, H3_REQUEST_INCOMPLETE,
    H3_REQUEST_REJECTED, H3_SETTINGS_ERROR, H3_STREAM_CREATION_ERROR, H3_VERSION_FALLBACK,
    QPACK_DECODER_STREAM_ERROR, QPACK_DECOMPRESSION_FAILED, QPACK_ENCODER_STREAM_ERROR,
    SETTINGS_H3_DATAGRAM,
};
pub use content_coding::{
    acceptable_codings, negotiate_accept_encoding, parse_content_encoding, CodingError,
    ContentCodingCache, ContentCoding, ContentEncodingPolicy, Decoder, Encoder,
};
pub use headers::{Header, Headers};
pub use limits::HttpLimits;
pub use priority::{
    PriorityParams, DEFAULT_URGENCY, PRIORITY_HEADER, URGENCY_HIGHEST, URGENCY_LOWEST,
};
pub use status::reason_phrase;
pub use stream::{
    write_request_body, ClientHandler, ClientHandlerFactory, ClientRequestHandle, ClientWritableCallback,
    ClientWriter, ClientWriterTask,
    ConnectionInfo, DiscardingClientWriter, DiscardingWriter, HttpRole, HttpStream,
    write_body, write_from, BodySource, ProtocolUpgradeHandler, ReadSource, ServerHandler, ServerHandlerFactory,
    ServerResponseHandle, ServerWriter, SourceEnd, WritableCallback,
};
pub use utils::{
    format_http_date, http_date_now, is_chunked_te, is_default_method, is_invalid_te, is_token,
    is_valid_header_name, is_valid_host, is_valid_request_target, method_implies_no_body,
    parse_content_length, parse_http_date,
};
pub use version::HttpVersion;
pub use hopf_core::VERSION;
