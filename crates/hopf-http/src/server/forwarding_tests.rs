// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Every handler decorator passes on every event to the handler it wraps.

use std::sync::{Arc, LazyLock, Mutex};

use hopf_auth::crypto::{encode_base64, generate_nonce_hex};
use hopf_auth::{
    CredentialStore, IdentityMaterial, PasswordStore, PasswordTrustPolicy, PeerContext,
    TrustDecision, TrustPolicy,
};
use hopf_core::ConnHandle;

use crate::auth::{
    build_digest_authorization, BasicAuthConfig, BasicAuthFactory, BearerAuthFactory,
    DigestAlgorithm, DigestAuthConfig, DigestAuthFactory,
};
use crate::server::header_hook::HeaderHookFactory;
use crate::server::{
    ConditionalServerFactory, ContentEncodingServerFactory, ServerContentEncodingPolicy,
};
use crate::{
    Headers, HttpLimits, ServerHandler, ServerHandlerFactory, ServerResponseHandle, ServerWriter,
};

type Events = Arc<Mutex<Vec<&'static str>>>;

struct Recorder(Events);

impl ServerHandler for Recorder {
    fn headers(&mut self, _: &mut dyn ServerWriter, _: &Headers) {
        self.0.lock().unwrap().push("headers");
    }
    fn request_trailers(&mut self, _: &mut dyn ServerWriter, _: &Headers) {
        self.0.lock().unwrap().push("trailers");
    }
    fn request_complete(&mut self, _: &mut dyn ServerWriter) {
        self.0.lock().unwrap().push("complete");
    }
    fn aborted(&mut self, _: &mut dyn ServerWriter, _: &std::io::Error) {
        self.0.lock().unwrap().push("aborted");
    }
}

struct Recording(Events);

impl ServerHandlerFactory for Recording {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(Recorder(Arc::clone(&self.0)))
    }
}

/// Keeps the last response headers.
#[derive(Default)]
struct Sink(Option<Headers>);

impl ServerWriter for Sink {
    fn headers(&mut self, headers: Headers) {
        self.0 = Some(headers);
    }
    fn start_response_body(&mut self) {}
    fn body_content(&mut self, data: &mut hopf_core::Bytes) {
        data.clear();
    }
    fn on_writable(&mut self, _: crate::WritableCallback) {}
    fn end_message(&mut self) {}
    fn conn_handle(&self) -> ConnHandle {
        ConnHandle::from_execute(Arc::new(|task| task()))
    }
    fn response_handle(&self) -> ServerResponseHandle {
        ServerResponseHandle::detached(self.conn_handle())
    }
    fn pause_body(&mut self) {}
    fn resume_body(&mut self) {}
}

fn request(authorization: Option<&str>) -> Headers {
    let mut h = Headers::new();
    h.set(":method", "GET");
    h.set(":path", "/");
    if let Some(value) = authorization {
        h.set("authorization", value);
    }
    h
}

/// Sends a request with trailers that is then cut off, and returns what the
/// wrapped handler heard.
fn heard(factory: &dyn ServerHandlerFactory, events: &Events, request: &Headers) -> Vec<&'static str> {
    events.lock().unwrap().clear();
    let mut handler = factory.create_handler();
    let mut sink = Sink::default();
    handler.headers(&mut sink, request);
    handler.request_trailers(&mut sink, &Headers::new());
    handler.aborted(&mut sink, &std::io::Error::from(std::io::ErrorKind::ConnectionReset));
    events.lock().unwrap().clone()
}

const ALL: [&str; 3] = ["headers", "trailers", "aborted"];

/// Made afresh for each run: a factory is given it and the request presents
/// it.
static PASSWORD: LazyLock<String> = LazyLock::new(|| generate_nonce_hex(16));

struct AnyToken;

impl TrustPolicy for AnyToken {
    fn evaluate(&self, _: &IdentityMaterial, _: &PeerContext) -> TrustDecision {
        TrustDecision::Accept
    }
}

fn basic(events: &Events) -> BasicAuthFactory {
    BasicAuthFactory::new(
        Arc::new(Recording(Arc::clone(events))),
        PasswordTrustPolicy::new().with_user("alice", PASSWORD.as_str()).shared(),
        BasicAuthConfig::new("test"),
    )
}

#[test]
fn basic_auth_forwards_every_event() {
    let events = Events::default();
    let credentials = encode_base64(format!("alice:{}", *PASSWORD).as_bytes());
    let got = heard(&basic(&events), &events, &request(Some(&format!("Basic {credentials}"))));
    assert_eq!(got, ALL);
}

#[test]
fn a_refused_request_tells_the_inner_handler_nothing() {
    let events = Events::default();
    assert_eq!(heard(&basic(&events), &events, &request(None)), Vec::<&str>::new());
}

#[test]
fn bearer_auth_forwards_every_event() {
    let events = Events::default();
    let factory =
        BearerAuthFactory::new(Arc::new(Recording(Arc::clone(&events))), Arc::new(AnyToken));
    assert_eq!(heard(&factory, &events, &request(Some("Bearer token"))), ALL);
}

#[test]
fn digest_auth_forwards_every_event() {
    let events = Events::default();
    let store: Arc<dyn CredentialStore> =
        Arc::new(PasswordStore::new().with_digest_realm("test").with_user("alice", PASSWORD.as_str()));
    let factory = DigestAuthFactory::new(
        Arc::new(Recording(Arc::clone(&events))),
        store,
        DigestAuthConfig::new("test"),
    );
    let mut challenge = Sink::default();
    factory.create_handler().headers(&mut challenge, &request(None));
    let challenge = challenge.0.unwrap();
    let nonce = challenge
        .get("www-authenticate")
        .and_then(|v| v.split("nonce=\"").nth(1))
        .and_then(|v| v.split('"').next())
        .unwrap();
    let creds = build_digest_authorization(
        DigestAlgorithm::Sha256,
        "alice",
        &PASSWORD,
        "test",
        nonce,
        "GET",
        "/",
    );
    let authorization = format!("Digest {creds}");
    assert_eq!(heard(&factory, &events, &request(Some(&authorization))), ALL);
}

#[test]
fn the_response_decorators_forward_every_event() {
    let events = Events::default();
    let inner = || -> Arc<dyn ServerHandlerFactory> { Arc::new(Recording(Arc::clone(&events))) };
    let hook = HeaderHookFactory::new(inner(), Arc::new(|_, _| {}));
    assert_eq!(heard(&hook, &events, &request(None)), ALL, "header hook");
    let conditional = ConditionalServerFactory::new(inner());
    assert_eq!(heard(&conditional, &events, &request(None)), ALL, "conditional");
    let coding = ContentEncodingServerFactory::new(
        inner(),
        ServerContentEncodingPolicy::new(&HttpLimits::default()),
    );
    assert_eq!(heard(&coding, &events, &request(None)), ALL, "content coding");
}
