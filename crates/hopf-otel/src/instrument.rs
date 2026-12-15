// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! HTTP Stream-level instrumentation (Gumdrop `Stream.initTelemetrySpan` parity).

use std::sync::{Arc, Mutex};

use hopf_core::Bytes;
use hopf_http::{
    ConnectionInfo, Headers, ProtocolUpgradeHandler, ServerHandler, ServerHandlerFactory,
    ServerResponseHandle, ServerWriter, WritableCallback,
};

use crate::access_log::{build_record, client_host, AccessRecordParams};
use crate::batch::ExportHandle;
use crate::metrics::{HttpServerMetrics, RequestTimer};
use crate::pipeline::TelemetryPipeline;
use crate::trace::{SpanKind, Trace};

/// Wraps a [`ServerHandlerFactory`] so each request gets a SERVER span + metrics.
///
/// Enable by wrapping your app factory when building the HTTP endpoint — same
/// idea as attaching Gumdrop `TelemetryConfig` on a listener.
pub struct InstrumentedServerFactory {
    inner: Arc<dyn ServerHandlerFactory>,
    export: ExportHandle,
    metrics: Option<Arc<HttpServerMetrics>>,
    traces_enabled: bool,
    access_enabled: bool,
    protocol_version: String,
}

impl InstrumentedServerFactory {
    /// Instrument `inner` using `pipeline` flags and exporters.
    pub fn new(inner: Arc<dyn ServerHandlerFactory>, pipeline: &TelemetryPipeline) -> Self {
        let metrics = if pipeline.config().metrics_enabled {
            Some(pipeline.http_metrics())
        } else {
            None
        };
        Self {
            inner,
            export: pipeline.export_handle(),
            metrics,
            traces_enabled: pipeline.config().traces_enabled,
            access_enabled: pipeline.accepts(hopf_core::LogLevel::Access),
            protocol_version: "HTTP/1.1".into(),
        }
    }

    /// Set the `network.protocol.version` attribute on access records (for example `HTTP/2.0`).
    pub fn with_protocol_version(mut self, version: impl Into<String>) -> Self {
        self.protocol_version = version.into();
        self
    }

    /// Manual construction (tests / custom wiring).
    pub fn with_parts(
        inner: Arc<dyn ServerHandlerFactory>,
        export: ExportHandle,
        metrics: Option<Arc<HttpServerMetrics>>,
        traces_enabled: bool,
        access_enabled: bool,
        protocol_version: impl Into<String>,
    ) -> Self {
        Self {
            inner,
            export,
            metrics,
            traces_enabled,
            access_enabled,
            protocol_version: protocol_version.into(),
        }
    }
}

impl ServerHandlerFactory for InstrumentedServerFactory {
    fn create_handler(&self) -> Box<dyn ServerHandler> {
        Box::new(InstrumentedHandler {
            inner: self.inner.create_handler(),
            export: self.export.clone(),
            metrics: self.metrics.clone(),
            traces_enabled: self.traces_enabled,
            access_enabled: self.access_enabled,
            protocol_version: self.protocol_version.clone(),
            exchange: None,
        })
    }
}

/// Recorded as the status of a request that was cut off before any response
/// was started, as HTTP servers' logs commonly do; it is never sent.
const NO_RESPONSE: u16 = 499;

/// One request and its response, shared by the handler and every deferred
/// handle it takes. It is recorded once, by whichever first ends it: the
/// response completing or upgrading, the request being aborted, or the last
/// holder letting go.
struct Exchange {
    export: ExportHandle,
    metrics: Option<Arc<HttpServerMetrics>>,
    access_enabled: bool,
    protocol_version: String,
    method: String,
    target: String,
    client_address: String,
    traceparent: Option<String>,
    timer: RequestTimer,
    progress: Mutex<Progress>,
}

#[derive(Default)]
struct Progress {
    request_bytes: u64,
    response_bytes: u64,
    /// Set once a response has been started.
    status: Option<u16>,
    response_ended: bool,
    /// The response may still be written after `request_complete`.
    deferred: bool,
    trace: Option<Trace>,
    recorded: bool,
}

impl Exchange {
    fn progress(&self) -> std::sync::MutexGuard<'_, Progress> {
        // Recording must still happen if a handler panicked.
        self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Record the exchange, if that has not been done. `cut_off` says why
    /// it ended short of a completed response.
    fn record(&self, cut_off: Option<&str>) {
        let (status, request_bytes, response_bytes, trace) = {
            let mut p = self.progress();
            if p.recorded {
                return;
            }
            p.recorded = true;
            let unanswered = if cut_off.is_some() { NO_RESPONSE } else { 200 };
            (
                p.status.unwrap_or(unanswered),
                p.request_bytes,
                p.response_bytes,
                p.trace.take(),
            )
        };

        let (trace_id, span_id) = trace
            .as_ref()
            .map(|trace| {
                let ctx = trace.root_span().context();
                (Some(ctx.trace_id), Some(ctx.span_id))
            })
            .unwrap_or((None, None));

        if let Some(trace) = trace {
            let root = trace.root_span();
            root.set_attribute("http.status_code", status.to_string());
            if let Some(why) = cut_off {
                root.set_status_error(why.to_string());
            } else if status >= 500 {
                root.set_status_error(format!("HTTP {status}"));
            } else {
                root.set_status_ok();
            }
            root.end();
            trace.end();
        }

        if let Some(m) = &self.metrics {
            m.request_completed(
                &self.method,
                status,
                self.timer.elapsed(),
                request_bytes,
                response_bytes,
            );
        }

        if self.access_enabled {
            let record = build_record(AccessRecordParams {
                client_address: &self.client_address,
                method: Some(self.method.as_str()),
                target: Some(self.target.as_str()),
                protocol_version: Some(self.protocol_version.as_str()),
                protocol_user: None,
                application_user: None,
                status_code: status,
                response_bytes,
                trace_id,
                span_id,
            });
            self.export.try_send_log(record);
        }
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let ended = self.progress().response_ended;
        self.record((!ended).then_some("request dropped before its response completed"));
    }
}

struct InstrumentedHandler {
    inner: Box<dyn ServerHandler>,
    export: ExportHandle,
    metrics: Option<Arc<HttpServerMetrics>>,
    traces_enabled: bool,
    access_enabled: bool,
    protocol_version: String,
    exchange: Option<Arc<Exchange>>,
}

impl InstrumentedHandler {
    fn begin(&mut self, headers: &Headers, response: &dyn ServerWriter) {
        let method = headers.method().unwrap_or("UNKNOWN").to_string();
        let target = headers.path().unwrap_or("-").to_string();
        let client_address = client_host(response.connection_info().remote_addr());
        let timer = RequestTimer::start();
        if let Some(m) = &self.metrics {
            m.request_started(&method);
        }

        let (trace, traceparent) = if self.traces_enabled {
            let span_name = format!("HTTP {method}");
            let t = Trace::from_traceparent(headers.get("traceparent"), span_name, SpanKind::Server);
            t.set_exporter(self.export.clone());
            let root = t.root_span();
            if let Some(m) = headers.method() {
                root.set_attribute("http.method", m);
            }
            if let Some(p) = headers.path() {
                root.set_attribute("http.target", p);
            }
            if let Some(a) = headers.authority() {
                root.set_attribute("http.host", a);
            }
            if let Some(s) = headers.scheme() {
                root.set_attribute("http.scheme", s);
            }
            let tp = t.traceparent();
            drop(root); // attributes set; keep root open until recorded
            (Some(t), Some(tp))
        } else {
            (None, None)
        };

        self.exchange = Some(Arc::new(Exchange {
            export: self.export.clone(),
            metrics: self.metrics.clone(),
            access_enabled: self.access_enabled,
            protocol_version: self.protocol_version.clone(),
            method,
            target,
            client_address,
            traceparent,
            timer,
            progress: Mutex::new(Progress {
                trace,
                ..Progress::default()
            }),
        }));
    }

    /// Run a callback of the wrapped handler against an instrumented writer.
    fn forward(
        &mut self,
        response: &mut dyn ServerWriter,
        callback: impl FnOnce(&mut dyn ServerHandler, &mut dyn ServerWriter),
    ) {
        match &self.exchange {
            Some(exchange) => callback(
                self.inner.as_mut(),
                &mut InstrumentedWriter {
                    inner: response,
                    exchange,
                },
            ),
            None => callback(self.inner.as_mut(), response),
        }
    }
}

impl ServerHandler for InstrumentedHandler {
    fn headers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
        self.begin(headers, response);
        self.forward(response, |inner, w| inner.headers(w, headers));
    }

    fn start_request_body(&mut self, response: &mut dyn ServerWriter) {
        self.forward(response, |inner, w| inner.start_request_body(w));
    }

    fn request_body_content(&mut self, response: &mut dyn ServerWriter, data: &[u8]) {
        if let Some(exchange) = &self.exchange {
            let mut p = exchange.progress();
            p.request_bytes = p.request_bytes.saturating_add(data.len() as u64);
        }
        self.forward(response, |inner, w| inner.request_body_content(w, data));
    }

    fn end_request_body(&mut self, response: &mut dyn ServerWriter) {
        self.forward(response, |inner, w| inner.end_request_body(w));
    }

    fn request_trailers(&mut self, response: &mut dyn ServerWriter, headers: &Headers) {
        self.forward(response, |inner, w| inner.request_trailers(w, headers));
    }

    fn request_complete(&mut self, response: &mut dyn ServerWriter) {
        self.forward(response, |inner, w| inner.request_complete(w));
        if let Some(exchange) = &self.exchange {
            let waiting = {
                let p = exchange.progress();
                p.deferred && !p.response_ended
            };
            if !waiting {
                exchange.record(None);
            }
        }
    }

    fn aborted(&mut self, response: &mut dyn ServerWriter, err: &std::io::Error) {
        // Recorded first: whatever the handler writes now goes nowhere.
        if let Some(exchange) = &self.exchange {
            exchange.record(Some(&format!("request aborted: {err}")));
        }
        self.forward(response, |inner, w| inner.aborted(w, err));
    }
}

struct InstrumentedWriter<'a> {
    inner: &'a mut dyn ServerWriter,
    exchange: &'a Arc<Exchange>,
}

impl ServerWriter for InstrumentedWriter<'_> {
    fn send_informational(&mut self, code: u16, headers: &Headers) {
        self.inner.send_informational(code, headers);
    }

    fn headers(&mut self, mut headers: Headers) {
        if let Some(tp) = &self.exchange.traceparent {
            if !headers.contains("traceparent") {
                headers.set("traceparent", tp.clone());
            }
        }
        self.exchange.progress().status = Some(headers.status_code());
        self.inner.headers(headers);
    }

    fn start_response_body(&mut self) {
        self.inner.start_response_body();
    }

    fn body_content(&mut self, data: &mut Bytes) {
        let offered = data.len();
        self.inner.body_content(data);
        let taken = (offered - data.len()) as u64;
        let mut p = self.exchange.progress();
        p.response_bytes = p.response_bytes.saturating_add(taken);
    }

    fn on_writable(&mut self, callback: WritableCallback) {
        let exchange = Arc::clone(self.exchange);
        self.inner.on_writable(Box::new(move |inner| {
            let mut writer = InstrumentedWriter { inner, exchange: &exchange };
            callback(&mut writer);
        }));
    }

    fn trailers(&mut self, headers: Headers) {
        self.inner.trailers(headers);
    }

    fn end_message(&mut self) {
        self.inner.end_message();
        self.exchange.progress().response_ended = true;
        self.exchange.record(None);
    }

    fn upgrade(&mut self, headers: Headers, handler: Box<dyn ProtocolUpgradeHandler>) -> bool {
        let status = headers.status_code();
        let upgraded = self.inner.upgrade(headers, handler);
        if upgraded {
            // The HTTP exchange ends here; what follows is the tunnel.
            {
                let mut p = self.exchange.progress();
                p.status = Some(status);
                p.response_ended = true;
            }
            self.exchange.record(None);
        }
        upgraded
    }

    fn connection_info(&self) -> ConnectionInfo {
        self.inner.connection_info()
    }

    fn traceparent(&self) -> Option<&str> {
        self.exchange.traceparent.as_deref()
    }

    fn conn_handle(&self) -> hopf_core::ConnHandle {
        self.inner.conn_handle()
    }

    fn response_handle(&self) -> ServerResponseHandle {
        self.exchange.progress().deferred = true;
        let exchange = Arc::clone(self.exchange);
        self.inner.response_handle().wrapped(move |writer, task| {
            task(&mut InstrumentedWriter {
                inner: writer,
                exchange: &exchange,
            });
        })
    }

    fn pause_request_body(&mut self) {
        self.inner.pause_request_body();
    }

    fn resume_request_body(&mut self) {
        self.inner.resume_request_body();
    }
}

#[cfg(test)]
mod tests {
    #[cfg_attr(not(feature = "integration"), allow(unused_imports))]
    use super::*;
    #[cfg_attr(not(feature = "integration"), allow(unused_imports))]
    use std::sync::Mutex;

    use hopf_http::Headers;

    #[cfg(feature = "integration")]
    struct Rec {
        seen_tp: Option<String>,
        status: u16,
    }

    #[cfg(feature = "integration")]
    struct Hello;
    #[cfg(feature = "integration")]
    impl ServerHandler for Hello {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            let body = b"ok";
            let mut h = Headers::new();
            h.status(200);
            h.set("content-length", body.len().to_string());
            // App can read traceparent for outbound clients.
            let _ = response.traceparent();
            response.headers(h);
            hopf_http::write_body(response, Bytes::from_static(body));
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
    }

    #[cfg(feature = "integration")]
    struct HelloFactory;
    #[cfg(feature = "integration")]
    impl ServerHandlerFactory for HelloFactory {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(Hello)
        }
    }

    #[cfg(feature = "integration")]
    struct CapturingWriter {
        headers: Option<Headers>,
        body: Vec<u8>,
        rec: Arc<Mutex<Rec>>,
    }

    #[cfg(feature = "integration")]
    impl ServerWriter for CapturingWriter {
        fn headers(&mut self, headers: Headers) {
            self.rec.lock().unwrap().status = headers.status_code();
            if let Some(tp) = headers.get("traceparent") {
                self.rec.lock().unwrap().seen_tp = Some(tp.to_string());
            }
            self.headers = Some(headers);
        }
        fn start_response_body(&mut self) {}
        fn body_content(&mut self, data: &mut Bytes) {
            self.body.extend_from_slice(data);
            data.clear();
        }
        fn on_writable(&mut self, _: WritableCallback) {}
        fn end_message(&mut self) {}

        fn conn_handle(&self) -> hopf_core::ConnHandle {
            hopf_core::ConnHandle::from_execute(std::sync::Arc::new(|task| task()))
        }

        fn response_handle(&self) -> hopf_http::ServerResponseHandle {
            // Deferred tasks run at once, against a writer like this one.
            let rec = Arc::clone(&self.rec);
            hopf_http::ServerResponseHandle::detached(self.conn_handle()).wrapped(move |_, task| {
                task(&mut CapturingWriter {
                    headers: None,
                    body: Vec::new(),
                    rec: Arc::clone(&rec),
                });
            })
        }

        fn pause_request_body(&mut self) {}
        fn resume_request_body(&mut self) {}

        fn upgrade(&mut self, _: Headers, _: Box<dyn hopf_http::ProtocolUpgradeHandler>) -> bool {
            true
        }
    }

    #[cfg(feature = "integration")]
    #[test]
    fn instrumented_injects_response_traceparent_and_continues() {
        let traces = std::env::temp_dir().join(format!(
            "hopf-otel-traces-{}.jsonl",
            std::process::id()
        ));
        let metrics = std::env::temp_dir().join(format!(
            "hopf-otel-metrics-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&traces);
        let _ = std::fs::remove_file(&metrics);

        let pipeline = TelemetryPipeline::start(
            crate::OtelConfig::new("http-test")
                .with_jsonl_traces(&traces)
                .with_jsonl_metrics(&metrics),
        )
        .unwrap();

        let factory = InstrumentedServerFactory::new(Arc::new(HelloFactory), &pipeline);
        let mut handler = factory.create_handler();

        let parent = Trace::new("upstream", SpanKind::Client);
        let inbound = parent.traceparent();

        let mut req = Headers::new();
        req.set(":method", "GET");
        req.set(":path", "/");
        req.set("traceparent", &inbound);

        let rec = Arc::new(Mutex::new(Rec {
            seen_tp: None,
            status: 0,
        }));
        let mut writer = CapturingWriter {
            headers: None,
            body: Vec::new(),
            rec: Arc::clone(&rec),
        };

        handler.headers(&mut writer, &req);
        handler.request_complete(&mut writer);

        let seen = rec.lock().unwrap().seen_tp.clone().expect("traceparent");
        let parent_ctx = crate::SpanContext::from_traceparent(&inbound).unwrap();
        let resp_ctx = crate::SpanContext::from_traceparent(&seen).unwrap();
        assert_eq!(resp_ctx.trace_id, parent_ctx.trace_id);
        assert_ne!(resp_ctx.span_id, parent_ctx.span_id);
        assert_eq!(writer.body, b"ok");

        pipeline.flush().unwrap();
        pipeline.shutdown();

        let body = std::fs::read_to_string(&traces).unwrap();
        assert!(body.contains("HTTP GET"), "{body}");
        assert!(body.contains("resourceSpans"), "{body}");
        let _ = std::fs::remove_file(&traces);
        let _ = std::fs::remove_file(&metrics);
    }

    #[cfg(feature = "integration")]
    #[test]
    fn access_log_emits_one_clf_line_per_protocol_version() {
        for (version, path_part) in [
            ("HTTP/1.1", "v1"),
            ("HTTP/2.0", "v2"),
            ("HTTP/3", "v3"),
        ] {
            let path = std::env::temp_dir().join(format!(
                "hopf-otel-access-{path_part}-{}.log",
                std::process::id()
            ));
            let _ = std::fs::remove_file(&path);
            let pipeline = TelemetryPipeline::start(
                crate::OtelConfig::new("access-test")
                    .with_access_log(
                        &path,
                        crate::AccessLogFormat::Clf,
                        crate::AccessLogUserSelection::ProtocolFirst,
                    )
                    .with_traces(false)
                    .with_metrics(false),
            )
            .unwrap();
            let factory = InstrumentedServerFactory::new(Arc::new(HelloFactory), &pipeline)
                .with_protocol_version(version);
            let mut handler = factory.create_handler();
            let mut req = Headers::new();
            req.set(":method", "GET");
            req.set(":path", "/access");
            let rec = Arc::new(Mutex::new(Rec {
                seen_tp: None,
                status: 0,
            }));
            let mut writer = CapturingWriter {
                headers: None,
                body: Vec::new(),
                rec: Arc::clone(&rec),
            };
            handler.headers(&mut writer, &req);
            handler.request_complete(&mut writer);
            pipeline.flush().unwrap();
            pipeline.shutdown();
            let body = std::fs::read_to_string(&path).unwrap();
            assert_eq!(body.matches("GET /access").count(), 1, "{body}");
            assert!(body.contains(version), "{body}");
            assert!(body.contains(" 200 2"), "{body}");
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn inject_traceparent_skips_existing() {
        let mut h = Headers::new();
        h.set("traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01");
        crate::inject_traceparent(&mut h, "00-cccccccccccccccccccccccccccccccc-dddddddddddddddd-01");
        assert_eq!(
            h.get("traceparent").unwrap(),
            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"
        );
    }

    /// Everything the wrapper passes between the application and the
    /// transport, in either direction.
    #[cfg(feature = "integration")]
    #[test]
    fn instrumented_forwards_every_event_and_response_method() {
        type Events = Arc<Mutex<Vec<&'static str>>>;

        struct Upgrade;
        impl hopf_http::ProtocolUpgradeHandler for Upgrade {
            fn receive(&mut self, _: &[u8]) {}
            fn take_outbound(&mut self) -> Vec<u8> {
                Vec::new()
            }
        }

        struct App(Events);
        impl ServerHandler for App {
            fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
                let _ = response.connection_info();
                response.trailers(Headers::new());
                assert!(response.upgrade(Headers::new(), Box::new(Upgrade)), "upgrade refused");
            }
            fn request_trailers(&mut self, _: &mut dyn ServerWriter, _: &Headers) {
                self.0.lock().unwrap().push("request trailers");
            }
            fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
            fn aborted(&mut self, _: &mut dyn ServerWriter, _: &std::io::Error) {
                self.0.lock().unwrap().push("aborted");
            }
        }
        struct AppFactory(Events);
        impl ServerHandlerFactory for AppFactory {
            fn create_handler(&self) -> Box<dyn ServerHandler> {
                Box::new(App(Arc::clone(&self.0)))
            }
        }

        struct Transport(Events);
        impl ServerWriter for Transport {
            fn headers(&mut self, _: Headers) {}
            fn start_response_body(&mut self) {}
            fn body_content(&mut self, data: &mut Bytes) {
                data.clear();
            }
            fn on_writable(&mut self, _: WritableCallback) {}
            fn end_message(&mut self) {}
            fn trailers(&mut self, _: Headers) {
                self.0.lock().unwrap().push("response trailers");
            }
            fn upgrade(&mut self, _: Headers, _: Box<dyn hopf_http::ProtocolUpgradeHandler>) -> bool {
                self.0.lock().unwrap().push("upgrade");
                true
            }
            fn connection_info(&self) -> hopf_http::ConnectionInfo {
                self.0.lock().unwrap().push("connection info");
                Default::default()
            }
            fn conn_handle(&self) -> hopf_core::ConnHandle {
                hopf_core::ConnHandle::from_execute(Arc::new(|task| task()))
            }
            fn response_handle(&self) -> hopf_http::ServerResponseHandle {
                hopf_http::ServerResponseHandle::detached(self.conn_handle())
            }
            fn pause_request_body(&mut self) {}
            fn resume_request_body(&mut self) {}
        }

        let pipeline = TelemetryPipeline::start(crate::OtelConfig::new("forwarding")).unwrap();
        let events = Events::default();
        let factory =
            InstrumentedServerFactory::new(Arc::new(AppFactory(Arc::clone(&events))), &pipeline);
        let mut handler = factory.create_handler();
        let mut transport = Transport(Arc::clone(&events));

        let mut request = Headers::new();
        request.set(":method", "GET");
        handler.headers(&mut transport, &request);
        handler.request_trailers(&mut transport, &Headers::new());
        handler.aborted(&mut transport, &std::io::Error::from(std::io::ErrorKind::ConnectionReset));
        pipeline.shutdown();

        assert_eq!(
            *events.lock().unwrap(),
            [
                // The wrapper's own, for the access record.
                "connection info",
                "connection info",
                "response trailers",
                "upgrade",
                "request trailers",
                "aborted",
            ]
        );
    }

    // ── Every request's record is closed, however the exchange ends ─────────

    #[cfg(feature = "integration")]
    type Slot = Arc<Mutex<Option<hopf_http::ServerResponseHandle>>>;

    /// Does `on_headers` with each request, and nothing else.
    #[cfg(feature = "integration")]
    #[derive(Clone)]
    struct Scripted {
        on_headers: fn(&mut dyn ServerWriter, &Slot),
        slot: Slot,
    }

    #[cfg(feature = "integration")]
    impl ServerHandler for Scripted {
        fn headers(&mut self, response: &mut dyn ServerWriter, _: &Headers) {
            (self.on_headers)(response, &self.slot);
        }
        fn request_complete(&mut self, _: &mut dyn ServerWriter) {}
    }

    #[cfg(feature = "integration")]
    impl ServerHandlerFactory for Scripted {
        fn create_handler(&self) -> Box<dyn ServerHandler> {
            Box::new(self.clone())
        }
    }

    #[cfg(feature = "integration")]
    struct Accepting;
    #[cfg(feature = "integration")]
    impl hopf_http::ProtocolUpgradeHandler for Accepting {
        fn receive(&mut self, _: &[u8]) {}
        fn take_outbound(&mut self) -> Vec<u8> {
            Vec::new()
        }
    }

    #[cfg(feature = "integration")]
    fn silent(_: &mut dyn ServerWriter, _: &Slot) {}

    #[cfg(feature = "integration")]
    fn defer(response: &mut dyn ServerWriter, slot: &Slot) {
        *slot.lock().unwrap() = Some(response.response_handle());
    }

    #[cfg(feature = "integration")]
    fn start_response(response: &mut dyn ServerWriter, _: &Slot) {
        let mut h = Headers::new();
        h.status(200);
        response.headers(h);
    }

    #[cfg(feature = "integration")]
    fn accept_tunnel(response: &mut dyn ServerWriter, _: &Slot) {
        let mut h = Headers::new();
        h.status(200);
        assert!(response.upgrade(h, Box::new(Accepting)));
    }

    /// An instrumented [`Scripted`] application and what was recorded of it.
    #[cfg(feature = "integration")]
    struct Recording {
        /// Present until dropped, which shuts it down.
        pipeline: Option<TelemetryPipeline>,
        factory: Arc<InstrumentedServerFactory>,
        slot: Slot,
        log: std::path::PathBuf,
    }

    #[cfg(feature = "integration")]
    impl Recording {
        fn new(name: &str, on_headers: fn(&mut dyn ServerWriter, &Slot)) -> Self {
            let log = std::env::temp_dir()
                .join(format!("hopf-otel-{name}-{}.log", std::process::id()));
            let _ = std::fs::remove_file(&log);
            let pipeline = TelemetryPipeline::start(
                crate::OtelConfig::new(name)
                    .with_access_log(
                        &log,
                        crate::AccessLogFormat::Clf,
                        crate::AccessLogUserSelection::ProtocolFirst,
                    )
                    .with_traces(false),
            )
            .unwrap();
            let slot = Slot::default();
            let app = Scripted { on_headers, slot: Arc::clone(&slot) };
            let factory = Arc::new(InstrumentedServerFactory::new(Arc::new(app), &pipeline));
            Self { pipeline: Some(pipeline), factory, slot, log }
        }

        fn writer(&self) -> CapturingWriter {
            let rec = Arc::new(Mutex::new(Rec { seen_tp: None, status: 0 }));
            CapturingWriter { headers: None, body: Vec::new(), rec }
        }

        /// A handler that has been given a request's headers.
        fn request(&self) -> Box<dyn ServerHandler> {
            let mut handler = self.factory.create_handler();
            let mut h = Headers::new();
            h.set(":method", "GET");
            h.set(":path", "/r");
            handler.headers(&mut self.writer(), &h);
            handler
        }

        fn deferred(&self) -> hopf_http::ServerResponseHandle {
            self.slot.lock().unwrap().take().expect("a response handle")
        }

        fn pipeline(&self) -> &TelemetryPipeline {
            self.pipeline.as_ref().unwrap()
        }

        fn active(&self) -> i64 {
            self.pipeline().http_metrics().active_requests()
        }

        fn lines(&self) -> Vec<String> {
            self.pipeline().flush().unwrap();
            let text = std::fs::read_to_string(&self.log).unwrap_or_default();
            text.lines().map(str::to_string).collect()
        }

        /// Exactly one record, ending `" <status> <bytes>"`, and nothing
        /// left counted as in progress.
        fn assert_recorded(&self, status_and_bytes: &str) {
            let lines = self.lines();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains(status_and_bytes), "{lines:?}");
            assert_eq!(self.active(), 0);
        }
    }

    #[cfg(feature = "integration")]
    impl Drop for Recording {
        fn drop(&mut self) {
            if let Some(pipeline) = self.pipeline.take() {
                pipeline.shutdown();
            }
            let _ = std::fs::remove_file(&self.log);
        }
    }

    #[cfg(feature = "integration")]
    fn cut() -> std::io::Error {
        std::io::Error::from(std::io::ErrorKind::ConnectionReset)
    }

    #[cfg(feature = "integration")]
    #[test]
    fn aborted_before_any_response_is_recorded() {
        let t = Recording::new("aborted-unanswered", silent);
        let mut handler = t.request();
        handler.aborted(&mut t.writer(), &cut());
        t.assert_recorded("\" 499 ");
    }

    #[cfg(feature = "integration")]
    #[test]
    fn aborted_during_a_response_keeps_its_status() {
        let t = Recording::new("aborted-started", start_response);
        let mut handler = t.request();
        handler.aborted(&mut t.writer(), &cut());
        t.assert_recorded("\" 200 ");
    }

    /// Not every transport calls `aborted` before letting a handler go.
    #[cfg(feature = "integration")]
    #[test]
    fn a_dropped_handler_is_recorded() {
        let t = Recording::new("dropped", silent);
        drop(t.request());
        t.assert_recorded("\" 499 ");
    }

    #[cfg(feature = "integration")]
    #[test]
    fn a_deferred_response_is_recorded_as_sent() {
        let t = Recording::new("deferred", defer);
        let mut handler = t.request();
        handler.request_complete(&mut t.writer());
        assert_eq!(t.active(), 1, "not answered yet");

        t.deferred().execute(|w| {
            let mut h = Headers::new();
            h.status(502);
            w.headers(h);
            hopf_http::write_body(w, Bytes::from_static(b"bad"));
        });
        t.assert_recorded("\" 502 3");
    }

    #[cfg(feature = "integration")]
    #[test]
    fn a_deferred_response_cut_off_is_recorded() {
        let t = Recording::new("deferred-cut", defer);
        let mut handler = t.request();
        handler.request_complete(&mut t.writer());
        handler.aborted(&mut t.writer(), &cut());
        t.assert_recorded("\" 499 ");
    }

    /// An upgraded HTTP/2 or HTTP/3 stream never reports its request
    /// complete, so the exchange ends with the upgrade.
    #[cfg(feature = "integration")]
    #[test]
    fn an_upgrade_closes_the_record() {
        let t = Recording::new("tunnel", accept_tunnel);
        let handler = t.request();
        t.assert_recorded("\" 200 ");
        drop(handler);
        t.assert_recorded("\" 200 ");
    }

    #[cfg(feature = "integration")]
    #[test]
    fn a_deferred_upgrade_closes_the_record() {
        let t = Recording::new("tunnel-deferred", defer);
        let _handler = t.request();
        t.deferred().execute(|w| accept_tunnel(w, &Slot::default()));
        t.assert_recorded("\" 200 ");
    }

    /// The same as it happens on the wire: an HTTP/1.1 client gives up part
    /// of the way through its upload.
    #[cfg(feature = "integration")]
    #[test]
    fn an_upload_cut_off_on_the_wire_is_recorded() {
        use std::io::Write;

        let t = Recording::new("upload-cut", silent);
        let rt = hopf_core::Runtime::start(hopf_core::RuntimeConfig::default()).unwrap();
        let factory = Arc::clone(&t.factory) as Arc<dyn ServerHandlerFactory>;
        let (addr, _) = rt
            .add_tcp_listener(hopf_core::TcpListenerConfig::new(
                "127.0.0.1:0".parse().unwrap(),
                move || {
                    Box::new(hopf_http::CleartextHttpEndpoint::new(
                        Arc::clone(&factory),
                        hopf_http::HttpLimits::default(),
                    )) as Box<dyn hopf_core::ProtocolHandler>
                },
            ))
            .unwrap();

        let mut client = std::net::TcpStream::connect(addr).unwrap();
        client
            .write_all(b"POST /up HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nhello")
            .unwrap();
        let wait = |done: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            while !done() && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        wait(&|| t.active() == 1);
        assert_eq!(t.active(), 1, "the request is in progress");
        drop(client);
        wait(&|| t.active() == 0);

        t.assert_recorded("\" 499 ");
    }
}
