// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The client against a scripted RESP server on loopback: what a real server
//! cannot be made to do on cue. An old server that does not know `HELLO`, a
//! wrong password, a connection dropped mid-pipeline, a reply nobody asked for,
//! a slow handshake, TLS.

mod common;

use common::scripted_server::*;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hopf_core::Runtime;
use hopf_redis::{
    ArgSource, BulkHandler, Command, Deadline, ElementsHandler, FieldsHandler, Flow, KeysHandler, KeysSink, RedisClient,
    RedisConfig, RedisError, RespLimits, SourceCtl, SourceRead, SourceWaker, StreamArg, StreamHandle,
};

use common::collect::Tree;
use common::*;

fn client(server: &Server, config: impl FnOnce(RedisConfig) -> RedisConfig) -> (Runtime, RedisClient) {
    let rt = runtime();
    let c = RedisClient::connect(rt.pick_worker(), config(RedisConfig::from_addr(server.addr)));
    (rt, c)
}

#[test]
fn a_server_without_hello_gets_resp2_with_auth_and_select() {
    let seen: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push(w.iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect());
        match name_of(w).as_str() {
            "HELLO" => s.reply("-ERR unknown command 'HELLO', with args beginning with: '3' 'AUTH' 'default' 'pw'\r\n"),
            "AUTH" | "SELECT" | "CLIENT" => s.reply("+OK\r\n"),
            "GET" => s.reply("$1\r\nv\r\n"),
            _ => s.reply("-ERR what\r\n"),
        }
    });
    let (rt, c) = client(&server, |c| c.password("pw").database(1).client_name("me"));
    let got = collect::get(&c, "k").unwrap();
    assert_eq!(got.map(|b| b.to_vec()), Some(b"v".to_vec()));
    assert!(!c.is_resp3());
    let words: Vec<String> = seen.lock().unwrap().iter().map(|w| w.join(" ")).collect();
    assert_eq!(
        words,
        vec![
            "HELLO 3 AUTH default pw SETNAME me",
            "AUTH pw",
            "CLIENT SETNAME me",
            "SELECT 1",
            "GET k"
        ]
    );
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_wrong_password_fails_the_waiting_commands_and_is_not_retried_in_resp2() {
    let hellos = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hellos);
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => {
            h.fetch_add(1, Ordering::SeqCst);
            s.reply("-WRONGPASS invalid username-password pair or user is disabled.\r\n");
        }
        other => panic!("nothing should follow a refused HELLO, got {other}"),
    });
    let (rt, c) = client(&server, |c| c.password("nope"));
    let err = call!(|cb| c.ping(cb)).unwrap_err();
    assert_eq!(err.server_code(), Some("WRONGPASS"), "{err}");
    // Soon after, a command fails at once without another attempt.
    let started = Instant::now();
    let err = call!(|cb| c.ping(cb)).unwrap_err();
    assert!(started.elapsed() < Duration::from_millis(80), "it failed fast");
    assert!(matches!(err, RedisError::Server(_) | RedisError::Connect(_)), "{err}");
    assert_eq!(hellos.load(Ordering::SeqCst), 1, "one attempt, not one per command");
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn commands_wait_for_the_handshake_and_go_out_in_order_afterwards() {
    #[derive(Debug, PartialEq)]
    enum Ev {
        HelloReplied,
        Got(String),
    }
    let events: Arc<Mutex<Vec<(Ev, Instant)>>> = Arc::default();
    let log = Arc::clone(&events);
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => {
            let log = Arc::clone(&log);
            let handle = s.endpoint.handle();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                log.lock().unwrap().push((Ev::HelloReplied, Instant::now()));
                handle.with_endpoint(|ep| ep.send(HELLO_OK.as_bytes()));
            });
        }
        "GET" => {
            log.lock().unwrap().push((Ev::Got(arg(w, 1)), Instant::now()));
            s.reply("$1\r\nv\r\n");
        }
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let (tx, rx) = mpsc::channel();
    for k in ["first", "second", "third"] {
        let tx = tx.clone();
        collect::get_with(&c, k, move |r| {
            let _ = tx.send((k, r.is_ok()));
        });
    }
    let got: Vec<_> = (0..3).map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
    assert_eq!(got, vec![("first", true), ("second", true), ("third", true)]);
    let ev = events.lock().unwrap();
    assert_eq!(ev[0].0, Ev::HelloReplied, "no command reached the server before HELLO was answered");
    let gets: Vec<_> = ev.iter().filter_map(|(e, _)| if let Ev::Got(k) = e { Some(k.clone()) } else { None }).collect();
    assert_eq!(gets, ["first", "second", "third"]);
    drop(ev);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn commands_are_written_without_waiting_for_earlier_replies() {
    // The server answers nothing until fifty commands have arrived. A client that
    // waited for each reply before sending the next would never get there.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => {
            s.held.push(w.to_vec());
            if s.held.len() == 50 {
                let mut out = Vec::new();
                for words in s.held.drain(..) {
                    let key = String::from_utf8_lossy(&words[1]).into_owned();
                    out.extend_from_slice(format!("${}\r\n{key}\r\n", key.len()).as_bytes());
                }
                s.reply(out);
            }
        }
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let (tx, rx) = mpsc::channel();
    for i in 0..50 {
        let tx = tx.clone();
        collect::get_with(&c, format!("k{i}"), move |r| {
            let _ = tx.send(r.unwrap().map(|b| String::from_utf8_lossy(&b).into_owned()));
        });
    }
    let got: Vec<_> = (0..50).map(|_| rx.recv_timeout(Duration::from_secs(5)).expect("all replies arrived").unwrap()).collect();
    assert_eq!(got, (0..50).map(|i| format!("k{i}")).collect::<Vec<_>>(), "each reply to its own command, in order");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_connection_dropped_mid_pipeline_fails_the_rest_once_each() {
    // seq 0 is HELLO; the three GETs are seq 1, 2 and 3.
    let server = serve(move |s, w| match (name_of(w).as_str(), s.seq) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", 1) => s.reply("$3\r\none\r\n"),
        ("GET", 2) => s.close(),
        _ => {}
    });
    let (rt, c) = client(&server, |c| c.command_timeout(None));
    let (tx, rx) = mpsc::channel();
    for i in 1..=3 {
        let tx = tx.clone();
        collect::get_with(&c, format!("k{i}"), move |r| {
            let _ = tx.send((i, r));
        });
    }
    let mut got: Vec<_> = (0..3).map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
    got.sort_by_key(|(i, _)| *i);
    assert!(got[0].1.is_ok(), "answered before the drop");
    assert!(matches!(&got[1].1, Err(RedisError::ConnectionLost(_))), "{:?}", got[1]);
    assert!(matches!(&got[2].1, Err(RedisError::ConnectionLost(_))), "{:?}", got[2]);
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "each callback ran once");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_reply_nobody_asked_for_drops_the_connection_and_the_next_command_reconnects() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "PING" if s.conn == 0 => {
            // Two replies to one command.
            s.reply("+PONG\r\n+SURPRISE\r\n");
        }
        "PING" => s.reply("+PONG\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    call!(|cb| c.ping(cb)).unwrap();
    for _ in 0..200 {
        if !c.is_ready() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!c.is_ready(), "the stray reply ended the connection");
    // The failed connection was a working one, so there is no hold-off.
    call!(|cb| c.ping(cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_command_that_timed_out_does_not_steal_the_reply_of_the_one_behind_it() {
    // Both replies come together, in order, 475 ms after `one` was issued: after
    // its 400 ms timeout, and within `two`'s, which was issued 150 ms later.
    let server = serve(move |s, w| match (name_of(w).as_str(), s.seq) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", 1) => s.held.push(w.to_vec()),
        ("GET", 2) => {
            s.held.push(w.to_vec());
            s.reply_after(Duration::from_millis(325), "$3\r\none\r\n$3\r\ntwo\r\n");
        }
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c.command_timeout(Some(Duration::from_millis(400))));
    let (tx1, rx1) = mpsc::channel();
    collect::get_with(&c, "one", move |r| {
        let _ = tx1.send(r);
    });
    thread::sleep(Duration::from_millis(150));
    let (tx2, rx2) = mpsc::channel();
    collect::get_with(&c, "two", move |r| {
        let _ = tx2.send(r);
    });
    assert_eq!(rx1.recv_timeout(Duration::from_secs(5)).unwrap().unwrap_err(), RedisError::Timeout);
    let two = rx2.recv_timeout(Duration::from_secs(5)).unwrap().unwrap();
    assert_eq!(two.as_deref(), Some(&b"two"[..]), "it got its own reply, not one's");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_server_that_comes_up_later_is_reached_after_the_backoff() {
    // A port nothing listens on yet.
    let addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let rt = runtime();
    let c = RedisClient::connect(
        rt.pick_worker(),
        RedisConfig::from_addr(addr).reconnect_backoff(Duration::from_millis(150), Duration::from_millis(150)),
    );
    let err = call!(|cb| c.ping(cb)).unwrap_err();
    assert!(matches!(err, RedisError::Connect(_)), "{err}");
    // During the hold-off, commands fail at once.
    let started = Instant::now();
    assert!(matches!(call!(|cb| c.ping(cb)).unwrap_err(), RedisError::Connect(_)));
    assert!(started.elapsed() < Duration::from_millis(100));
    // The server starts; once the hold-off is over the next command connects.
    let server = serve_on(addr, None, move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        _ => s.reply("+PONG\r\n"),
    });
    thread::sleep(Duration::from_millis(250));
    call!(|cb| c.ping(cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_name_that_does_not_resolve_is_a_connect_error() {
    let rt = runtime();
    let c = RedisClient::connect(rt.pick_worker(), RedisConfig::new("no-such-host.invalid", 6379));
    let err = call!(|cb| c.ping(cb)).unwrap_err();
    assert!(matches!(err, RedisError::Connect(_)), "{err}");
    rt.shutdown();
}

#[test]
fn tls_to_a_server_with_a_trusted_certificate() {
    use hopf_core::ClientTlsBuilder;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["redis.test".to_string()]).unwrap().self_signed(&key).unwrap();
    let creds = hopf_core::server_credentials_from_pem_bytes(cert.pem().as_bytes(), key.serialize_pem().as_bytes()).unwrap();
    let acceptor = hopf_core::ServerTlsBuilder::new().credentials(creds).build().unwrap();
    let server = serve_on("127.0.0.1:0".parse().unwrap(), Some(acceptor), move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => s.reply("$6\r\nsecret\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let rt = runtime();
    let trusted = ClientTlsBuilder::new().trust_anchors([hopf_core::Bytes::copy_from_slice(cert.der())]).build();
    let c = RedisClient::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr).tls(trusted, "redis.test"));
    assert_eq!(collect::get(&c, "k").unwrap().map(|b| b.to_vec()), Some(b"secret".to_vec()));
    c.close();

    // The public WebPKI does not know this certificate: the connect fails.
    let untrusting = ClientTlsBuilder::new().public_trust().build();
    let c = RedisClient::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr).tls(untrusting, "redis.test"));
    let err = call!(|cb| c.ping(cb)).unwrap_err();
    assert!(matches!(err, RedisError::Connect(_)), "{err}");
    // And the wrong name does too.
    let trusted = ClientTlsBuilder::new().trust_anchors([hopf_core::Bytes::copy_from_slice(cert.der())]).build();
    let c = RedisClient::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr).tls(trusted, "other.test"));
    let err = call!(|cb| c.ping(cb)).unwrap_err();
    assert!(matches!(err, RedisError::Connect(_)), "{err}");
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_command_issued_while_a_callback_holds_a_lock_is_not_reentered() {
    // `send` returns before the callback runs, even when the command fails at once.
    let rt = runtime();
    let c = RedisClient::connect(rt.pick_worker(), RedisConfig::new("127.0.0.1", 1));
    c.close();
    let gate = Arc::new(Mutex::new(()));
    let (tx, rx) = mpsc::channel();
    {
        let _held = gate.lock().unwrap();
        let g = Arc::clone(&gate);
        c.ping(move |r| {
            let _wait = g.lock().unwrap();
            let _ = tx.send(r);
        });
    }
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap_err(), RedisError::Closed);
    rt.shutdown();
}

// ---- publish/subscribe and push messages ----

use hopf_redis::{AggKind, InvalidationSink, ReplyKind, ReplySink, RedisSubscriber, Scalar, StrKind, SubscriptionChange, SubscriptionKind};

fn b(s: &str) -> hopf_core::Bytes {
    hopf_core::Bytes::copy_from_slice(s.as_bytes())
}

fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {what}");
}

#[test]
fn a_resp2_server_delivers_messages_as_arrays_and_they_are_read_as_such() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply("-ERR unknown command 'HELLO'\r\n"),
        "SUBSCRIBE" => {
            for (i, ch) in w[1..].iter().enumerate() {
                let name = String::from_utf8_lossy(ch);
                s.reply(format!("*3\r\n$9\r\nsubscribe\r\n${}\r\n{name}\r\n:{}\r\n", name.len(), i + 1));
            }
            s.reply("*3\r\n$7\r\nmessage\r\n$1\r\na\r\n$2\r\nhi\r\n");
        }
        _ => s.reply("+OK\r\n"),
    });
    let rt = runtime();
    let rec = Recorder::default();
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr), rec.clone());
    sub.subscribe(&["a", "b"]);
    rec.wait_for("the message", |e| e.iter().any(|x| matches!(x, Event::Message(_))));
    assert_eq!(
        rec.events(),
        vec![
            Event::Connected(false),
            Event::Change(SubscriptionChange::Subscribed {
                kind: SubscriptionKind::Channel,
                name: b("a"),
                count: 1
            }),
            Event::Change(SubscriptionChange::Subscribed {
                kind: SubscriptionKind::Channel,
                name: b("b"),
                count: 2
            }),
            Event::Message(Msg::channel("a", "hi")),
        ]
    );
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

/// A sink that writes down the events of the pushes it is given, with each
/// string whole.
struct PushEvents {
    log: Arc<Mutex<Vec<String>>>,
    text: String,
}

impl PushEvents {
    fn new(log: &Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            log: Arc::clone(log),
            text: String::new(),
        }
    }

    fn note(&self, s: String) {
        self.log.lock().unwrap().push(s);
    }
}

impl ReplySink for PushEvents {
    fn begin_reply(&mut self, kind: ReplyKind) {
        self.note(format!("begin {kind:?}"));
    }
    fn scalar(&mut self, v: Scalar<'_>) -> Flow {
        self.note(format!("{v:?}"));
        Flow::Continue
    }
    fn error(&mut self, line: &str) -> Flow {
        self.note(format!("error {line}"));
        Flow::Continue
    }
    fn begin_aggregate(&mut self, kind: AggKind, len: Option<usize>) -> Flow {
        self.note(format!("agg {kind:?} {len:?}"));
        Flow::Continue
    }
    fn end_aggregate(&mut self) -> Flow {
        self.note("end agg".into());
        Flow::Continue
    }
    fn begin_string(&mut self, _kind: StrKind, len: Option<usize>) -> Flow {
        self.text.clear();
        self.note(format!("str {len:?}"));
        Flow::Continue
    }
    fn string_chunk(&mut self, data: &[u8]) -> Flow {
        self.text.push_str(&String::from_utf8_lossy(data));
        Flow::Continue
    }
    fn end_string(&mut self) -> Flow {
        self.note(format!("text {}", self.text));
        Flow::Continue
    }
    fn end_reply(&mut self, skipped: bool) {
        self.note(format!("end {skipped}"));
    }
}

#[test]
fn a_push_of_a_kind_nobody_knows_reaches_the_sink_as_events_and_replies_keep_their_place() {
    // GET, then an unknown push, then the second GET's reply.
    let server = serve(move |s, w| match (name_of(w).as_str(), s.seq) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", 1) => s.reply("$1\r\n1\r\n>3\r\n$5\r\nweird\r\n:7\r\n$1\r\nx\r\n"),
        ("GET", _) => s.reply("$1\r\n2\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let pushes = Arc::new(Mutex::new(Vec::new()));
    c.set_push_sink(PushEvents::new(&pushes));
    assert_eq!(collect::get(&c, "a").unwrap().map(|v| v.to_vec()), Some(b"1".to_vec()));
    assert_eq!(collect::get(&c, "b").unwrap().map(|v| v.to_vec()), Some(b"2".to_vec()));
    assert_eq!(
        *pushes.lock().unwrap(),
        vec![
            "begin Push",
            "agg Push Some(3)",
            "str Some(5)",
            "text weird",
            "Int(7)",
            "str Some(1)",
            "text x",
            "end agg",
            "end false",
        ]
    );
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn invalidations_between_replies_reach_the_sink_and_a_replaced_sink_takes_the_next_push() {
    let server = serve(move |s, w| match (name_of(w).as_str(), s.seq) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", 1) => s.reply(">2\r\n$10\r\ninvalidate\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\n1\r\n"),
        ("GET", 2) => s.reply(">2\r\n$10\r\ninvalidate\r\n_\r\n$1\r\n2\r\n"),
        ("GET", _) => s.reply(">2\r\n$10\r\ninvalidate\r\n*1\r\n$1\r\nc\r\n$1\r\n3\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let first = Invalidated::default();
    c.set_push_sink(InvalidationSink::new(first.clone()));
    assert_eq!(collect::get(&c, "k").unwrap().map(|v| v.to_vec()), Some(b"1".to_vec()));
    assert_eq!(collect::get(&c, "k").unwrap().map(|v| v.to_vec()), Some(b"2".to_vec()));
    assert_eq!(first.seen(), vec!["a", "b", "*"]);
    let second = Invalidated::default();
    c.set_push_sink(InvalidationSink::new(second.clone()));
    assert_eq!(collect::get(&c, "k").unwrap().map(|v| v.to_vec()), Some(b"3".to_vec()));
    assert_eq!(second.seen(), vec!["c"]);
    assert_eq!(first.seen(), vec!["a", "b", "*"], "the old sink heard nothing more");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_push_with_no_handler_is_discarded_without_disturbing_anything() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        _ => s.reply(">2\r\n$5\r\nweird\r\n:1\r\n+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    call!(|cb| c.ping(cb)).unwrap();
    call!(|cb| c.ping(cb)).unwrap();
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_subscriber_whose_connection_goes_silent_notices_and_comes_back() {
    // Connection 0 answers nothing after the handshake; connection 1 behaves.
    let seen: Arc<Mutex<Vec<(usize, String)>>> = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push((s.conn, name_of(w)));
        match name_of(w).as_str() {
            "HELLO" => s.reply(HELLO_OK),
            "SUBSCRIBE" if s.conn == 0 => {} // never acknowledged, never answers a PING
            "SUBSCRIBE" => s.reply(">3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:1\r\n"),
            "PING" if s.conn == 0 => {}
            "PING" => s.reply("+PONG\r\n"),
            _ => s.reply("+OK\r\n"),
        }
    });
    let rt = runtime();
    let rec = Recorder::default();
    let sub = RedisSubscriber::connect(
        rt.pick_worker(),
        RedisConfig::from_addr(server.addr)
            .ping_interval(Some(Duration::from_millis(100)))
            .reconnect_backoff(Duration::from_millis(20), Duration::from_millis(50)),
        rec.clone(),
    );
    sub.subscribe(&["c"]);
    rec.wait_for("the second connection to subscribe", |e| e.iter().any(|x| matches!(x, Event::Change(_))));
    let events = rec.events();
    assert_eq!(events[0], Event::Connected(false));
    assert!(events.contains(&Event::Disconnected), "{events:?}");
    assert!(events.contains(&Event::Connected(true)));
    let log = seen.lock().unwrap().clone();
    assert!(log.contains(&(0, "PING".into())), "it pinged the quiet connection: {log:?}");
    assert!(log.contains(&(1, "SUBSCRIBE".into())), "and subscribed again on the new one: {log:?}");
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

/// A server that acknowledges a subscription to `c`, then sends `after`.
fn subscribed_then(after: impl Fn(&mut Session) + Send + Sync + 'static) -> Server {
    serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "SUBSCRIBE" => {
            s.reply(">3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:1\r\n");
            after(s);
        }
        _ => s.reply("+PONG\r\n"),
    })
}

#[test]
fn a_subscriber_is_given_a_huge_message_in_chunks_and_the_next_one_whole() {
    const SIZE: usize = 64 * 1024 * 1024;
    let server = subscribed_then(|s| {
        s.stream(
            &format!(">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n${SIZE}\r\n"),
            SIZE,
            "\r\n>3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$2\r\nok\r\n",
        )
    });
    let rt = runtime();
    let counter = Counter::default();
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr), counter.clone());
    sub.subscribe(&["c"]);
    wait_until("both messages", || counter.messages.load(Ordering::SeqCst) == 2);
    assert_eq!(counter.bytes.load(Ordering::SeqCst), SIZE + 2);
    assert!(counter.chunks.load(Ordering::SeqCst) > 100, "it arrived in many chunks");
    assert_eq!(*counter.lengths.lock().unwrap(), vec![Some(SIZE as u64), Some(2)]);
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_handler_that_pauses_holds_the_connection_and_it_is_not_taken_for_dead() {
    const SIZE: usize = 16 * 1024 * 1024;
    let server = subscribed_then(|s| {
        s.stream(
            &format!(">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n${SIZE}\r\n"),
            SIZE,
            "\r\n>3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$2\r\nok\r\n",
        )
    });
    let rt = runtime();
    let counter = Counter::default();
    counter.pause_next.store(true, Ordering::SeqCst);
    let sub = RedisSubscriber::connect(
        rt.pick_worker(),
        RedisConfig::from_addr(server.addr).ping_interval(Some(Duration::from_millis(100))),
        counter.clone(),
    );
    sub.subscribe(&["c"]);
    wait_until("the handler to pause", || counter.paused.load(Ordering::SeqCst) == 1);
    // Held for several times the time after which a silent connection is dropped.
    thread::sleep(Duration::from_millis(100));
    let held_at = counter.bytes.load(Ordering::SeqCst);
    thread::sleep(Duration::from_millis(700));
    assert_eq!(counter.bytes.load(Ordering::SeqCst), held_at, "nothing is read while it is paused");
    assert!(held_at < SIZE, "the message is not all in: {held_at}");
    assert_eq!(counter.disconnects.load(Ordering::SeqCst), 0, "the connection was not dropped for being quiet");
    assert!(sub.is_connected());

    sub.resume();
    wait_until("both messages", || counter.messages.load(Ordering::SeqCst) == 2);
    assert_eq!(counter.bytes.load(Ordering::SeqCst), SIZE + 2, "and nothing was lost");
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    // A resume with nothing paused does nothing.
    sub.resume();
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_message_the_handler_skips_is_dropped_alone() {
    let server = subscribed_then(|s| {
        s.reply(
            ">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$3\r\none\r\n\
             >3\r\n$7\r\nmessage\r\n$4\r\nskip\r\n$11\r\nnot-wanted!\r\n\
             >3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$3\r\ntwo\r\n",
        )
    });
    let rt = runtime();
    let rec = Recorder::default();
    *rec.skip_channel.lock().unwrap() = Some(b"skip".to_vec());
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr), rec.clone());
    sub.subscribe(&["c"]);
    rec.wait_for("the two wanted messages", |e| e.iter().filter(|x| matches!(x, Event::Message(_))).count() == 2);
    assert_eq!(rec.messages(), vec![Msg::channel("c", "one"), Msg::channel("c", "two")]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1, "the connection was not redialled");
    assert!(!rec.events().iter().any(|e| matches!(e, Event::Dropped(_) | Event::Disconnected)));
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_channel_over_the_limit_is_dropped_and_reported_and_the_connection_goes_on() {
    let long = "x".repeat(40);
    let server = subscribed_then(move |s| {
        s.reply(format!(
            ">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\n1\r\n\
             >3\r\n$7\r\nmessage\r\n${}\r\n{long}\r\n$1\r\n2\r\n\
             >3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\n3\r\n",
            long.len()
        ))
    });
    let rt = runtime();
    let rec = Recorder::default();
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr).max_field(16), rec.clone());
    sub.subscribe(&["c"]);
    rec.wait_for("both ordinary messages", |e| e.iter().filter(|x| matches!(x, Event::Message(_))).count() == 2);
    assert_eq!(rec.messages(), vec![Msg::channel("c", "1"), Msg::channel("c", "3")]);
    let dropped: Vec<_> = rec.events().into_iter().filter(|e| matches!(e, Event::Dropped(_))).collect();
    assert_eq!(dropped, vec![Event::Dropped("an identifier in the reply is longer than 16 bytes".into())]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_subscribers_handler_can_take_an_invalidate_push_through_a_sink_and_ignores_other_pushes() {
    let server = subscribed_then(|s| {
        s.reply(
            ">3\r\n$5\r\nweird\r\n:7\r\n$1\r\nx\r\n\
             >2\r\n$10\r\ninvalidate\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n\
             >3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$2\r\nhi\r\n",
        )
    });
    let rt = runtime();
    let mut rec = Recorder::default();
    let inv = Invalidated::default();
    rec.invalidations = Some(inv.clone());
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr), rec.clone());
    sub.subscribe(&["c"]);
    rec.wait_for("the message", |e| e.iter().any(|x| matches!(x, Event::Message(_))));
    assert_eq!(inv.seen(), vec!["a", "b"]);
    assert_eq!(rec.messages(), vec![Msg::channel("c", "hi")]);
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_handler_may_close_its_own_subscriber_from_inside_a_callback() {
    struct Closer(Arc<Mutex<Option<RedisSubscriber>>>, Arc<AtomicUsize>);
    impl hopf_redis::SubscriberHandler for Closer {
        fn message_begin(&mut self, _h: &hopf_redis::MessageHeader<'_>, _len: Option<u64>) -> Flow {
            Flow::Continue
        }
        fn message_chunk(&mut self, _data: &[u8]) -> Flow {
            Flow::Continue
        }
        fn message_end(&mut self) {
            if let Some(sub) = self.0.lock().unwrap().as_ref() {
                sub.close();
            }
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }
    let server = subscribed_then(|s| {
        s.reply(
            ">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\n1\r\n\
             >3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\n2\r\n",
        )
    });
    let rt = runtime();
    let slot: Arc<Mutex<Option<RedisSubscriber>>> = Arc::default();
    let ends = Arc::new(AtomicUsize::new(0));
    let sub = RedisSubscriber::connect(
        rt.pick_worker(),
        RedisConfig::from_addr(server.addr),
        Closer(Arc::clone(&slot), Arc::clone(&ends)),
    );
    *slot.lock().unwrap() = Some(sub.clone());
    sub.subscribe(&["c"]);
    wait_until("the handler to have run", || ends.load(Ordering::SeqCst) >= 1);
    wait_until("the subscriber to be closed", || !sub.is_connected());
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_busy_connection_is_not_mistaken_for_a_dead_one() {
    // The server keeps sending messages but never answers a PING: traffic is
    // life enough.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "SUBSCRIBE" => {
            s.reply(">3\r\n$9\r\nsubscribe\r\n$1\r\nc\r\n:1\r\n");
            let handle = s.endpoint.handle();
            thread::spawn(move || {
                for _ in 0..30 {
                    thread::sleep(Duration::from_millis(40));
                    handle.with_endpoint(|ep| ep.send(b">3\r\n$7\r\nmessage\r\n$1\r\nc\r\n$1\r\nx\r\n"));
                }
            });
        }
        _ => {}
    });
    let rt = runtime();
    let rec = Recorder::default();
    let sub = RedisSubscriber::connect(
        rt.pick_worker(),
        RedisConfig::from_addr(server.addr).ping_interval(Some(Duration::from_millis(100))),
        rec.clone(),
    );
    sub.subscribe(&["c"]);
    rec.wait_for("thirty messages", |e| e.iter().filter(|x| matches!(x, Event::Message(_))).count() == 30);
    assert!(!rec.events().contains(&Event::Disconnected));
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn what_was_subscribed_to_before_and_after_a_drop_is_sent_again_in_full() {
    let subscribes: Arc<Mutex<Vec<(usize, Vec<String>)>>> = Arc::default();
    let log = Arc::clone(&subscribes);
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "SUBSCRIBE" | "PSUBSCRIBE" => {
            log.lock().unwrap().push((s.conn, w.iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect()));
            if s.conn == 0 && name_of(w) == "PSUBSCRIBE" {
                s.close();
            }
        }
        _ => {}
    });
    let rt = runtime();
    let rec = Recorder::default();
    // The subscriptions are asked for before the connection is up.
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr), rec.clone());
    sub.subscribe(&["b", "a"]);
    rec.wait_for("the first connection", |e| e.contains(&Event::Connected(false)));
    sub.psubscribe(&["p*"]); // the server drops the connection on this
    rec.wait_for("the reconnect", |e| e.contains(&Event::Connected(true)));
    wait_until("the second connection's subscriptions", || subscribes.lock().unwrap().iter().filter(|(c, _)| *c == 1).count() == 2);
    let log = subscribes.lock().unwrap().clone();
    let second: Vec<_> = log.iter().filter(|(c, _)| *c == 1).map(|(_, w)| w.join(" ")).collect();
    assert_eq!(second, vec!["SUBSCRIBE a b", "PSUBSCRIBE p*"], "everything wanted, one command per kind");
    sub.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_closed_subscriber_stops_dialling() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        _ => {}
    });
    let rt = runtime();
    let rec = Recorder::default();
    let sub = RedisSubscriber::connect(rt.pick_worker(), RedisConfig::from_addr(server.addr), rec.clone());
    rec.wait_for("connected", |e| e.contains(&Event::Connected(false)));
    sub.close();
    thread::sleep(Duration::from_millis(400));
    assert_eq!(server.connections.load(Ordering::SeqCst), 1, "it did not reconnect after close");
    assert!(!sub.is_connected());
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn wait_and_waitaof_on_a_single_server_are_plain_commands_whatever_the_slot_key() {
    let seen: Arc<Mutex<Vec<Vec<String>>>> = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push(w.iter().map(|x| String::from_utf8_lossy(x).into_owned()).collect());
        match name_of(w).as_str() {
            "HELLO" => s.reply(HELLO_OK),
            "WAIT" => s.reply(":3\r\n"),
            "WAITAOF" => s.reply("*2\r\n:1\r\n:2\r\n"),
            other => panic!("unexpected {other}"),
        }
    });
    let (rt, c) = client(&server, |c| c);
    assert_eq!(call!(|cb| c.wait_replicas("ignored", 2, 150, cb)).unwrap(), 3);
    assert_eq!(call!(|cb| c.wait_aof("also ignored", 1, 2, 150, cb)).unwrap(), (1, 2));
    let sent: Vec<String> = seen.lock().unwrap().iter().skip(1).map(|w| w.join(" ")).collect();
    assert_eq!(sent, vec!["WAIT 2 150", "WAITAOF 1 2 150"]);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn wait_inside_multi_fails_at_once_and_is_not_queued() {
    let waits = Arc::new(AtomicUsize::new(0));
    let w2 = Arc::clone(&waits);
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "MULTI" | "DISCARD" => s.reply("+OK\r\n"),
        "WAIT" => {
            w2.fetch_add(1, Ordering::SeqCst);
            s.reply(":1\r\n");
        }
        other => panic!("unexpected {other}"),
    });
    let (rt, c) = client(&server, |c| c);
    call!(|cb| c.multi(cb)).unwrap();
    let started = Instant::now();
    let err = call!(|cb| c.wait_replicas("k", 1, 1000, cb)).unwrap_err();
    assert!(matches!(err, RedisError::Unexpected(_)), "{err:?}");
    assert!(err.to_string().contains("MULTI"), "{err}");
    let err = call!(|cb| c.wait_aof("k", 0, 1, 1000, cb)).unwrap_err();
    assert!(matches!(err, RedisError::Unexpected(_)), "{err:?}");
    assert!(started.elapsed() < Duration::from_millis(500), "it failed without waiting for the server");
    assert_eq!(waits.load(Ordering::SeqCst), 0, "nothing was sent to be queued");
    // Once the transaction is over it is an ordinary command again.
    call!(|cb| c.discard(cb)).unwrap();
    assert_eq!(call!(|cb| c.wait_replicas("k", 1, 100, cb)).unwrap(), 1);
    assert_eq!(waits.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_wait_has_the_server_timeout_on_top_of_the_command_timeout_and_zero_means_no_deadline() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        // Answered after 350 ms: longer than the 100 ms command timeout.
        "WAIT" if arg(w, 2) == "300" => s.reply_after(Duration::from_millis(350), ":1\r\n"),
        "WAIT" if arg(w, 2) == "0" => s.reply_after(Duration::from_millis(350), ":4\r\n"),
        "WAIT" => {} // never answered
        other => panic!("unexpected {other}"),
    });
    let (rt, c) = client(&server, |c| c.command_timeout(Some(Duration::from_millis(100))));
    // 100 + 300 ms allows an answer that takes 350.
    assert_eq!(call!(|cb| c.wait_replicas("k", 1, 300, cb)).unwrap(), 1);
    // No server timeout, no client deadline either.
    assert_eq!(call!(|cb| c.wait_replicas("k", 1, 0, cb)).unwrap(), 4);
    // An answer that never comes ends at the command timeout plus the server's.
    let started = Instant::now();
    let err = call!(|cb| c.wait_replicas("k", 1, 200, cb)).unwrap_err();
    assert!(matches!(err, RedisError::Timeout), "{err:?}");
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(280) && took < Duration::from_secs(2), "{took:?}");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn the_handshake_does_not_use_up_the_room_max_pending_gives_the_callers_commands() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        // The handshake is still in flight while the commands arrive.
        "HELLO" => s.reply_after(Duration::from_millis(300), HELLO_OK),
        "PING" => s.reply("+PONG\r\n"),
        other => panic!("unexpected {other}"),
    });
    let (rt, c) = client(&server, |c| c.max_pending(2));
    std::thread::sleep(Duration::from_millis(100)); // HELLO has been sent, and not answered
    let (tx, rx) = mpsc::channel();
    for _ in 0..2 {
        let tx = tx.clone();
        c.ping(move |r| tx.send(r).unwrap());
    }
    // Room for two commands means room for two, whatever the connection is
    // doing for itself meanwhile; a third is over the limit.
    assert_eq!(call!(|cb| c.ping(cb)).unwrap_err(), RedisError::Overloaded);
    for _ in 0..2 {
        rx.recv_timeout(Duration::from_secs(5)).unwrap().expect("accepted and answered");
    }
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

// ---- the health check on a command connection ----

/// The commands a scripted server was sent, by connection.
type Seen = Arc<Mutex<Vec<(usize, String)>>>;

fn seen_count(seen: &Seen, conn: usize, name: &str) -> usize {
    seen.lock().unwrap().iter().filter(|(c, n)| *c == conn && n == name).count()
}

fn wait_for_reply<T>(rx: &mpsc::Receiver<T>, what: &str) -> T {
    rx.recv_timeout(Duration::from_secs(3)).unwrap_or_else(|_| panic!("no reply: {what}"))
}

#[test]
fn a_black_holed_connection_is_closed_and_what_it_owed_fails_with_connection_lost() {
    // Connection 0 answers its handshake and then nothing at all: no reset, no
    // close, no reply to a PING. Connection 1 is a healthy server.
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push((s.conn, name_of(w)));
        match (name_of(w).as_str(), s.conn) {
            ("HELLO", _) => s.reply(HELLO_OK),
            (_, 0) => {}
            ("GET", _) => s.reply("$2\r\nok\r\n"),
            _ => s.reply("+PONG\r\n"),
        }
    });
    let (rt, c) = client(&server, |c| {
        c.ping_interval(Some(Duration::from_millis(100))).command_timeout(Some(Duration::from_secs(30)))
    });
    let started = Instant::now();
    let (tx, rx) = mpsc::channel();
    for k in ["k1", "k2"] {
        let tx = tx.clone();
        collect::get_with(&c, k, move |r| tx.send(r).unwrap());
    }
    for _ in 0..2 {
        let err = wait_for_reply(&rx, "a command on the black-holed connection").unwrap_err();
        assert!(matches!(err, RedisError::ConnectionLost(_)), "{err:?}");
    }
    assert!(started.elapsed() < Duration::from_secs(2), "detected within a few intervals: {:?}", started.elapsed());
    assert_eq!(seen_count(&seen, 0, "PING"), 0, "no probe is queued behind what the server owes");
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "each callback ran once");

    // The next command dials afresh and is answered.
    assert_eq!(collect::get(&c, "k3").unwrap().map(|b| b.to_vec()), Some(b"ok".to_vec()));
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_connection_that_never_finishes_its_handshake_is_given_up_on() {
    let server = serve(move |_s, _w| {}); // HELLO is never answered
    let (rt, c) = client(&server, |c| {
        c.ping_interval(Some(Duration::from_millis(100))).command_timeout(Some(Duration::from_secs(30)))
    });
    let (tx, rx) = mpsc::channel();
    collect::get_with(&c, "k", move |r| tx.send(r).unwrap());
    let err = wait_for_reply(&rx, "a command waiting for the handshake").unwrap_err();
    assert!(matches!(err, RedisError::Connect(_)), "{err:?}");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn traffic_of_any_kind_counts_as_life() {
    // The replies take far longer in all than the interval, but none of the
    // silences does.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => {
            let i = s.seq as u64; // 1, 2, 3, 4, 5
            s.reply_after(Duration::from_millis(100 * i), format!("${}\r\nk{i}\r\n", 2));
        }
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| {
        c.ping_interval(Some(Duration::from_millis(160))).command_timeout(Some(Duration::from_secs(30)))
    });
    let (tx, rx) = mpsc::channel();
    for _ in 0..5 {
        let tx = tx.clone();
        collect::get_with(&c, "k", move |r| tx.send(r).unwrap());
    }
    let got: Vec<_> = (0..5).map(|_| wait_for_reply(&rx, "a slow but steady server").unwrap()).collect();
    assert_eq!(got.len(), 5);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1, "the connection was kept");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn an_idle_connection_is_never_closed_for_being_quiet() {
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push((s.conn, name_of(w)));
        match name_of(w).as_str() {
            "HELLO" => s.reply(HELLO_OK),
            _ => s.reply("+PONG\r\n"),
        }
    });
    let (rt, c) = client(&server, |c| c.ping_interval(Some(Duration::from_millis(50))));
    call!(|cb| c.ping(cb)).unwrap();
    thread::sleep(Duration::from_millis(700)); // many intervals with nothing outstanding
    assert!(c.is_ready());
    assert_eq!(seen_count(&seen, 0, "PING"), 1, "only the caller's own: nothing was sent for it");
    // A command after the long quiet is not mistaken for a dead connection.
    call!(|cb| c.ping(cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_command_the_server_may_hold_is_not_taken_for_a_dead_connection() {
    // A server holding a blocking command says nothing meanwhile, so silence
    // proves nothing: with commands that may block outstanding, the
    // connection is left to the commands' own timeouts.
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push((s.conn, name_of(w)));
        if name_of(w) == "HELLO" {
            s.reply(HELLO_OK);
        }
    });
    // No command timeout: nothing says how long a command may take.
    let (rt, unbounded) = client(&server, |c| c.ping_interval(Some(Duration::from_millis(50))).command_timeout(None));
    let (tx, rx) = mpsc::channel();
    collect::get_with(&unbounded, "k", move |r| tx.send(r).unwrap());
    // A WAIT is held by the server for up to its own timeout.
    let waiting = RedisClient::connect(
        rt.pick_worker(),
        RedisConfig::from_addr(server.addr)
            .ping_interval(Some(Duration::from_millis(50)))
            .command_timeout(Some(Duration::from_secs(30))),
    );
    let (wtx, wrx) = mpsc::channel();
    waiting.wait_replicas("k", 1, 20_000, move |r| wtx.send(r).unwrap());
    thread::sleep(Duration::from_millis(700));
    assert!(rx.try_recv().is_err() && wrx.try_recv().is_err(), "neither was failed");
    assert_eq!(server.connections.load(Ordering::SeqCst), 2, "no connection was dropped and redialled");
    unbounded.close();
    waiting.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_silent_connection_in_the_middle_of_a_transaction_is_dropped_without_a_probe() {
    // A PING inside a MULTI would be queued into the transaction and change what
    // EXEC returns, so none is ever sent.
    let seen: Seen = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push((s.conn, name_of(w)));
        if name_of(w) == "HELLO" {
            s.reply(HELLO_OK);
        }
    });
    let (rt, c) = client(&server, |c| {
        c.ping_interval(Some(Duration::from_millis(100))).command_timeout(Some(Duration::from_secs(30)))
    });
    let (tx, rx) = mpsc::channel();
    c.transaction(vec![hopf_redis::Command::new("SET").arg("k").arg("v")], collect::TreeSink::new(move |r| tx.send(r).unwrap()));
    let err = wait_for_reply(&rx, "a transaction on the black-holed connection").unwrap_err();
    assert!(matches!(err, RedisError::ConnectionLost(_)), "{err:?}");
    assert_eq!(seen_count(&seen, 0, "PING"), 0, "nothing was slipped into the transaction");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_transaction_refused_when_queued_reports_that_error_even_when_every_reply_arrives_in_one_read() {
    // The replies to MULTI, the refused command and EXEC come together, in one
    // write: EXEC's reply is being read before the callbacks of the replies
    // before it have run, so the refusal has to be noted as it is read.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "MULTI" | "NOSUCHCOMMAND" => {}
        "EXEC" => s.reply("+OK\r\n-ERR unknown command 'NOSUCHCOMMAND'\r\n-EXECABORT Transaction discarded because of previous errors.\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let err = collect::transaction(&c, vec![Command::new("NOSUCHCOMMAND")]).unwrap_err();
    assert!(matches!(&err, RedisError::Server(e) if e.code == "ERR" && e.message.contains("unknown command")), "{err:?}");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn one_command_can_have_a_timeout_of_its_own_with_the_client_default_set_or_unset() {
    // GET "slow" is answered (with 7) after 400 ms, "never" not at all.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" if arg(w, 1) == "never" => {}
        "GET" => s.reply_after(Duration::from_millis(400), ":7\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let get = |key: &str| Command::new("GET").arg(key);
    let is_slow = |v: hopf_redis::ScalarValue| v == hopf_redis::ScalarValue::Int(7);
    for default in [Some(Duration::from_millis(150)), None] {
        let (rt, c) = client(&server, |c| c.command_timeout(default));
        let label = format!("default {default:?}");

        // Longer than the default: it waits for the reply the default would not.
        let reply = call!(|cb| c.send_with_deadline(&get("slow"), Deadline::After(Duration::from_secs(5)), cb));
        assert!(is_slow(reply.unwrap()), "{label}");
        let reply = call!(|cb| c.send_with_deadline(&get("slow"), Deadline::Never, cb));
        assert!(is_slow(reply.unwrap()), "{label}");

        // A reply after the timeout does not call back a second time, and does
        // not disturb the next command.
        let (tx, rx) = mpsc::channel();
        c.send_with_deadline(&get("slow"), Deadline::After(Duration::from_millis(100)), move |r| tx.send(r).unwrap());
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap().unwrap_err(), RedisError::Timeout, "{label}");
        thread::sleep(Duration::from_millis(500)); // the late reply arrives
        assert!(rx.try_recv().is_err(), "{label}: called back once only");
        assert!(c.is_ready(), "{label}");
        // Shorter than the default (or one where there was none): it gives up in time.
        // Last, because the server never answers this one, and replies are matched in order.
        let started = Instant::now();
        let err = call!(|cb| c.send_with_deadline(&get("never"), Deadline::After(Duration::from_millis(50)), cb)).unwrap_err();
        assert_eq!(err, RedisError::Timeout, "{label}");
        assert!(started.elapsed() < Duration::from_millis(140), "{label}: {:?}", started.elapsed());
        c.close();
        rt.shutdown();
    }
    server.rt.shutdown();
}

// ---- replies are read as events, in pieces, and never held beyond their budget ----

#[test]
fn a_reply_that_arrives_in_several_reads_is_one_reply() {
    // The reply to the first GET is written in three pieces with pauses between
    // them, so the client reads it in three. So is an array holding a string
    // cut in the middle.
    let server = serve(move |s, w| match (name_of(w).as_str(), arg(w, 1).as_str()) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", "split") => {
            s.reply("$10\r\n01");
            s.reply_after(Duration::from_millis(120), "2345");
            s.reply_after(Duration::from_millis(240), "6789\r\n");
        }
        ("MGET", _) => {
            s.reply("*2\r\n$5\r\nab");
            s.reply_after(Duration::from_millis(120), "cde\r\n:7");
            s.reply_after(Duration::from_millis(240), "\r\n");
        }
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    assert_eq!(collect::get(&c, "split").unwrap().map(|b| b.to_vec()), Some(b"0123456789".to_vec()));
    let got = collect::tree(&c, &Command::new("MGET").arg("a").arg("b")).unwrap();
    assert_eq!(got, Tree::Array(vec![Tree::bulk("abcde"), Tree::Int(7)]));
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_reply_that_is_not_a_single_value_is_skipped_and_fails_only_its_own_command() {
    // A callback that takes a single value is never given a string or a collection,
    // however small: it fails with `Unexpected`, and the reply is discarded as it arrives.
    let bulk = |n: usize| format!("${n}\r\n{}\r\n", "x".repeat(n));
    let server = serve(move |s, w| match (name_of(w).as_str(), arg(w, 1).as_str()) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("INCR", "big") => s.reply(bulk(5000)),
        ("INCR", "list") => s.reply(format!("*3\r\n{}{}{}", bulk(2), bulk(5000), bulk(2))),
        ("INCR", _) => s.reply(":5\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    // Pipelined: the one in the middle is a string, the ones either side are numbers.
    let (tx, rx) = mpsc::channel();
    for (i, k) in ["small", "big", "small"].into_iter().enumerate() {
        let tx = tx.clone();
        c.incr(k, move |r| tx.send((i, r)).unwrap());
    }
    let mut got: Vec<_> = (0..3).map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
    got.sort_by_key(|(i, _)| *i);
    assert!(got[0].1.is_ok() && got[2].1.is_ok(), "{got:?}");
    let err = got[1].1.clone().unwrap_err();
    assert!(matches!(&err, RedisError::Unexpected(m) if m.contains("send_streaming")), "{err:?}");

    // The same for a collection: that command fails, and nothing after it is disturbed.
    let err = call!(|cb| c.incr("list", cb)).unwrap_err();
    assert!(matches!(err, RedisError::Unexpected(_)), "{err:?}");
    assert_eq!(call!(|cb| c.incr("small", cb)).unwrap(), 5);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1, "the connection was never dropped");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_reply_discarded_past_the_limit_closes_the_connection_and_the_next_command_redials() {
    let limits = RespLimits {
        max_skip: 100_000,
        ..RespLimits::default()
    };
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        // Long after the client has given up on it, and larger than it will discard.
        "GET" if s.conn == 0 => {
            let mut reply = format!("${}\r\n", 500_000).into_bytes();
            reply.extend(std::iter::repeat_n(b'x', 500_000));
            reply.extend_from_slice(b"\r\n");
            s.reply_after(Duration::from_millis(250), reply);
        }
        // A real server answers in order: behind the large reply, on the first connection.
        "PING" if s.conn == 0 => s.reply_after(Duration::from_millis(600), "+PONG\r\n"),
        "PING" => s.reply("+PONG\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| {
        c.limits(limits).command_timeout(Some(Duration::from_millis(100))).ping_interval(None)
    });
    assert_eq!(collect::get(&c, "k").unwrap_err(), RedisError::Timeout);
    // The PING waits behind the reply being discarded; when the discard is
    // abandoned the connection goes, and it with it.
    let err = call!(|cb| c.send_with_deadline(&Command::new("PING"), Deadline::After(Duration::from_secs(10)), cb)).unwrap_err();
    assert!(matches!(err, RedisError::ConnectionLost(_)), "{err:?}");
    call!(|cb| c.ping(cb)).expect("the next command dials again and is answered");
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

// ---- streaming sinks ----

/// What a handler of the streaming tests was told, and when it is done.
#[derive(Default)]
struct Told {
    nil: bool,
    begun: Option<Option<u64>>,
    chunks: usize,
    bytes: usize,
    ended: bool,
    outcome: Option<Result<(), RedisError>>,
    /// Elements, as (index, bytes) per element, for the array shapes.
    elements: Vec<(usize, Vec<u8>)>,
    nils: Vec<usize>,
    keys: Vec<Vec<u8>>,
    fields: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pairs: Option<Option<usize>>,
}

type Shared = Arc<Mutex<Told>>;

fn wait_outcome(told: &Shared) -> Result<(), RedisError> {
    for _ in 0..1500 {
        if let Some(o) = told.lock().unwrap().outcome.clone() {
            return o;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("the command never finished");
}

/// A bulk handler that records, and can pause or skip at its first chunk.
struct Bulk {
    told: Shared,
    pause_first: bool,
    skip_first: bool,
}

impl Bulk {
    fn new() -> (Self, Shared) {
        let told: Shared = Arc::default();
        (
            Self {
                told: Arc::clone(&told),
                pause_first: false,
                skip_first: false,
            },
            told,
        )
    }
}

impl BulkHandler for Bulk {
    fn nil(&mut self) {
        self.told.lock().unwrap().nil = true;
    }
    fn begin(&mut self, len: Option<u64>) {
        self.told.lock().unwrap().begun = Some(len);
    }
    fn chunk(&mut self, data: &[u8]) -> Flow {
        let mut t = self.told.lock().unwrap();
        t.chunks += 1;
        t.bytes += data.len();
        if t.chunks == 1 && self.skip_first {
            return Flow::Skip;
        }
        if t.chunks == 1 && self.pause_first {
            return Flow::Pause;
        }
        Flow::Continue
    }
    fn end(&mut self) {
        self.told.lock().unwrap().ended = true;
    }
    fn finished(&mut self, outcome: Result<(), RedisError>) {
        self.told.lock().unwrap().outcome = Some(outcome);
    }
}

/// The first argument of a command, or nothing.
fn a1(w: &[Vec<u8>]) -> String {
    w.get(1).map(|a| String::from_utf8_lossy(a).into_owned()).unwrap_or_default()
}

fn bulk_reply(n: usize) -> Vec<u8> {
    let mut v = format!("${n}\r\n").into_bytes();
    v.extend(std::iter::repeat_n(b'x', n));
    v.extend_from_slice(b"\r\n");
    v
}

#[test]
fn a_reply_streams_to_a_bulk_handler_as_chunks_without_a_limit_on_its_size() {
    // Far over anything a callback could be given: no limit applies here.
    let server = serve(move |s, w| match (name_of(w).as_str(), a1(w).as_str()) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", "big") => s.stream("$3145728\r\n", 3 * 1024 * 1024, "\r\n"),
        ("GET", "none") => s.reply("$-1\r\n"),
        ("GET", "wrongtype") => s.reply("-WRONGTYPE not a string\r\n"),
        ("GET", "number") => s.reply(":7\r\n"),
        ("PING", _) => s.reply("+PONG\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);

    let (h, told) = Bulk::new();
    c.get("big", h);
    wait_outcome(&told).unwrap();
    {
        let t = told.lock().unwrap();
        assert_eq!(t.begun, Some(Some(3 * 1024 * 1024)));
        assert_eq!(t.bytes, 3 * 1024 * 1024);
        assert!(t.chunks > 1, "a large value arrives in chunks: {}", t.chunks);
        assert!(t.ended);
    }

    let (h, told) = Bulk::new();
    c.get("none", h);
    wait_outcome(&told).unwrap();
    assert!(told.lock().unwrap().nil);

    let (h, told) = Bulk::new();
    c.get("wrongtype", h);
    let err = wait_outcome(&told).unwrap_err();
    assert_eq!(err.server_code(), Some("WRONGTYPE"), "{err:?}");

    let (h, told) = Bulk::new();
    c.get("number", h);
    let err = wait_outcome(&told).unwrap_err();
    assert!(matches!(err, RedisError::Unexpected(_)), "a reply of the wrong shape: {err:?}");

    // Every one of them left the connection in step.
    call!(|cb| c.ping(cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

/// Records what an elements handler was told.
struct Elements(Shared);

impl ElementsHandler for Elements {
    fn begin(&mut self, len: Option<usize>) {
        self.0.lock().unwrap().pairs = Some(len);
    }
    fn nil(&mut self, index: usize) {
        self.0.lock().unwrap().nils.push(index);
    }
    fn element_begin(&mut self, index: usize, _len: Option<u64>) {
        self.0.lock().unwrap().elements.push((index, Vec::new()));
    }
    fn element_chunk(&mut self, index: usize, data: &[u8]) -> Flow {
        let mut t = self.0.lock().unwrap();
        let last = t.elements.last_mut().unwrap();
        assert_eq!(last.0, index);
        last.1.extend_from_slice(data);
        Flow::Continue
    }
    fn finished(&mut self, outcome: Result<(), RedisError>) {
        self.0.lock().unwrap().outcome = Some(outcome);
    }
}

#[test]
fn an_array_of_payloads_streams_each_element_in_its_place() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "MGET" => {
            let mut reply = b"*3\r\n$2\r\nab\r\n_\r\n".to_vec();
            reply.extend_from_slice(&bulk_reply(200_000));
            s.reply(reply);
        }
        "SMEMBERS" => s.reply("*2\r\n$1\r\na\r\n:5\r\n"),
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let told: Shared = Arc::default();
    c.mget(&["a", "b", "c"], Elements(Arc::clone(&told)));
    wait_outcome(&told).unwrap();
    {
        let t = told.lock().unwrap();
        assert_eq!(t.pairs, Some(Some(3)));
        assert_eq!(t.nils, vec![1], "the null element is reported by its index");
        assert_eq!(t.elements.len(), 2);
        assert_eq!((t.elements[0].0, t.elements[0].1.as_slice()), (0, &b"ab"[..]));
        assert_eq!((t.elements[1].0, t.elements[1].1.len()), (2, 200_000));
    }
    // An element that is not a string is a reply of the wrong shape, and it is reported, not guessed at.
    let told: Shared = Arc::default();
    c.smembers("k", Elements(Arc::clone(&told)));
    assert!(matches!(wait_outcome(&told).unwrap_err(), RedisError::Unexpected(_)));
    call!(|cb| c.ping(cb)).unwrap();
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

struct Keys(Shared);

impl KeysHandler for Keys {
    fn key(&mut self, key: &[u8]) -> Flow {
        self.0.lock().unwrap().keys.push(key.to_vec());
        Flow::Continue
    }
    fn finished(&mut self, outcome: Result<(), RedisError>) {
        self.0.lock().unwrap().outcome = Some(outcome);
    }
}

#[test]
fn identifiers_arrive_whole_and_one_that_is_too_long_fails_only_its_reply() {
    let server = serve(move |s, w| match (name_of(w).as_str(), a1(w).as_str()) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("KEYS", "short") => s.reply("*3\r\n$3\r\none\r\n$3\r\ntwo\r\n$5\r\nthree\r\n"),
        ("KEYS", "long") => {
            let mut reply = b"*2\r\n$3\r\none\r\n".to_vec();
            reply.extend_from_slice(&bulk_reply(5000));
            s.reply(reply);
        }
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let told: Shared = Arc::default();
    c.keys("short", Keys(Arc::clone(&told)));
    wait_outcome(&told).unwrap();
    assert_eq!(told.lock().unwrap().keys, vec![b"one".to_vec(), b"two".to_vec(), b"three".to_vec()]);

    // A limit of 100 bytes: the 5000-byte identifier is refused, the one before it was delivered.
    let told: Shared = Arc::default();
    c.send_streaming(&Command::new("KEYS").arg("long"), KeysSink::with_max_field(Keys(Arc::clone(&told)), 100));
    let err = wait_outcome(&told).unwrap_err();
    assert_eq!(err, RedisError::FieldTooLong { limit: 100 });
    assert_eq!(told.lock().unwrap().keys, vec![b"one".to_vec()]);
    call!(|cb| c.ping(cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

struct Fields(Shared);

impl FieldsHandler for Fields {
    fn begin(&mut self, pairs: Option<usize>) {
        self.0.lock().unwrap().pairs = Some(pairs);
    }
    fn field(&mut self, field: &[u8]) -> Flow {
        self.0.lock().unwrap().fields.push((field.to_vec(), None));
        Flow::Continue
    }
    fn value_nil(&mut self) {}
    fn value_begin(&mut self, _len: Option<u64>) {
        self.0.lock().unwrap().fields.last_mut().unwrap().1 = Some(Vec::new());
    }
    fn value_chunk(&mut self, data: &[u8]) -> Flow {
        self.0.lock().unwrap().fields.last_mut().unwrap().1.as_mut().unwrap().extend_from_slice(data);
        Flow::Continue
    }
    fn finished(&mut self, outcome: Result<(), RedisError>) {
        self.0.lock().unwrap().outcome = Some(outcome);
    }
}

#[test]
fn a_hash_streams_its_fields_whole_and_its_values_in_chunks_in_either_protocol() {
    let hash = |resp3: bool| {
        let mut r = if resp3 { b"%2\r\n".to_vec() } else { b"*4\r\n".to_vec() };
        r.extend_from_slice(b"$1\r\na\r\n$3\r\none\r\n$1\r\nb\r\n");
        r.extend_from_slice(&bulk_reply(150_000));
        r
    };
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" if arg(w, 1) == "3" => s.reply(HELLO_OK),
        "HELLO" => s.reply("-ERR unknown command 'HELLO'\r\n"),
        "HGETALL" => {
            let resp3 = s.conn == 0;
            s.reply(hash(resp3));
        }
        _ => s.reply("+OK\r\n"),
    });
    for resp2 in [false, true] {
        let (rt, c) = client(&server, |c| if resp2 { c.resp2_only() } else { c });
        // Connection 0 is RESP3, connection 1 RESP2: the reply form follows.
        let told: Shared = Arc::default();
        c.hgetall("h", Fields(Arc::clone(&told)));
        wait_outcome(&told).unwrap();
        let t = told.lock().unwrap();
        assert_eq!(t.pairs, Some(Some(2)), "resp2: {resp2}");
        assert_eq!(t.fields.len(), 2);
        assert_eq!((t.fields[0].0.as_slice(), t.fields[0].1.as_deref()), (&b"a"[..], Some(&b"one"[..])));
        assert_eq!(t.fields[1].0, b"b");
        assert_eq!(t.fields[1].1.as_ref().map(Vec::len), Some(150_000));
        drop(t);
        c.close();
        rt.shutdown();
    }
    server.rt.shutdown();
}

/// Waits for the handle a pausing handler's command was given.
fn wait_chunks(told: &Shared, n: usize) {
    for _ in 0..1000 {
        if told.lock().unwrap().chunks >= n {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("no chunk arrived");
}

#[test]
fn a_paused_reply_stops_all_reading_and_neither_timeout_nor_health_check_fires_meanwhile() {
    // 16 MiB is far more than a socket and the ring hold, so the server's writes stall.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => s.stream("$16777216\r\n", 16 * 1024 * 1024, "\r\n"),
        _ => s.reply("+PONG\r\n"),
    });
    // A command timeout and a health check, each far shorter than the pause.
    let (rt, c) = client(&server, |c| {
        c.command_timeout(Some(Duration::from_millis(150))).ping_interval(Some(Duration::from_millis(100)))
    });
    let (mut h, told) = Bulk::new();
    h.pause_first = true;
    let stream: StreamHandle = c.get("k", h);
    wait_chunks(&told, 1);
    thread::sleep(Duration::from_millis(100));
    let chunks_then = told.lock().unwrap().chunks;
    let bytes_then = told.lock().unwrap().bytes;
    thread::sleep(Duration::from_millis(800)); // many timeouts and health intervals
    assert_eq!(told.lock().unwrap().chunks, chunks_then, "nothing more was delivered while paused");
    assert!(told.lock().unwrap().outcome.is_none(), "the command did not time out and the connection was not dropped");
    assert!(bytes_then < 4 * 1024 * 1024, "only a ring's worth was read: {bytes_then}");

    stream.resume();
    wait_outcome(&told).unwrap();
    assert_eq!(told.lock().unwrap().bytes, 16 * 1024 * 1024, "the same reply, from where it stopped");
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    call!(|cb| c.ping(cb)).unwrap();
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_resume_before_the_pause_has_taken_effect_leaves_no_pause() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => s.stream("$1048576\r\n", 1024 * 1024, "\r\n"),
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    // A handler that resumes at once, from inside the chunk that paused it.
    struct Eager {
        told: Shared,
        handle: Arc<Mutex<Option<StreamHandle>>>,
    }
    impl BulkHandler for Eager {
        fn chunk(&mut self, data: &[u8]) -> Flow {
            let mut t = self.told.lock().unwrap();
            t.chunks += 1;
            t.bytes += data.len();
            if t.chunks == 1 {
                // The handle is set by the time the second thread asks: spin for it.
                let handle = Arc::clone(&self.handle);
                thread::spawn(move || {
                    for _ in 0..500 {
                        if let Some(h) = handle.lock().unwrap().as_ref() {
                            h.resume();
                            return;
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                });
                return Flow::Pause;
            }
            Flow::Continue
        }
        fn finished(&mut self, outcome: Result<(), RedisError>) {
            self.told.lock().unwrap().outcome = Some(outcome);
        }
    }
    let told: Shared = Arc::default();
    let cell: Arc<Mutex<Option<StreamHandle>>> = Arc::default();
    let h = c.get("k", Eager { told: Arc::clone(&told), handle: Arc::clone(&cell) });
    *cell.lock().unwrap() = Some(h);
    wait_outcome(&told).unwrap();
    assert_eq!(told.lock().unwrap().bytes, 1024 * 1024);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_streaming_command_is_timed_by_silence_not_by_how_long_the_reply_takes() {
    // A reply that takes 1.2 s in all, in pieces 60 ms apart, to a client that
    // gives a command 250 ms: each piece is life.
    let server = serve(move |s, w| match (name_of(w).as_str(), a1(w).as_str()) {
        ("HELLO", _) => s.reply(HELLO_OK),
        ("GET", "slow") => {
            s.reply("$20\r\n");
            for i in 1..=20u64 {
                s.reply_after(Duration::from_millis(60 * i), "x");
            }
            s.reply_after(Duration::from_millis(60 * 21), "\r\n");
        }
        // Starts, then says nothing more.
        ("GET", "stall") => s.reply("$100\r\nabc"),
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c.command_timeout(Some(Duration::from_millis(250))).ping_interval(None));
    let (h, told) = Bulk::new();
    let started = Instant::now();
    c.get("slow", h);
    wait_outcome(&told).unwrap();
    assert!(started.elapsed() > Duration::from_millis(1000), "it took longer than the timeout: {:?}", started.elapsed());
    assert_eq!(told.lock().unwrap().bytes, 20);

    // A reply that stops half-way is a timeout, 250 ms after the last of it.
    let (h, told) = Bulk::new();
    let started = Instant::now();
    c.get("stall", h);
    let err = wait_outcome(&told).unwrap_err();
    assert_eq!(err, RedisError::Timeout);
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(240) && waited < Duration::from_millis(900), "{waited:?}");
    assert_eq!(told.lock().unwrap().bytes, 3, "what came before the stall was delivered");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_sink_that_skips_or_a_consumer_that_cancels_ends_its_command_and_nothing_else() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => s.stream("$2097152\r\n", 2 * 1024 * 1024, "\r\n"),
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);

    // Skip, from inside the sink.
    let (mut h, told) = Bulk::new();
    h.skip_first = true;
    c.get("a", h);
    assert_eq!(wait_outcome(&told).unwrap_err(), RedisError::Cancelled);
    assert_eq!(told.lock().unwrap().chunks, 1, "nothing was delivered after Skip");
    call!(|cb| c.ping(cb)).unwrap();

    // Cancel, from outside, while the reply is paused.
    let (mut h, told) = Bulk::new();
    h.pause_first = true;
    let stream = c.get("b", h);
    wait_chunks(&told, 1);
    thread::sleep(Duration::from_millis(100));
    stream.cancel();
    assert_eq!(wait_outcome(&told).unwrap_err(), RedisError::Cancelled);
    assert_eq!(told.lock().unwrap().chunks, 1);

    // The connection carries on, in step, and was never redialled.
    call!(|cb| c.ping(cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_connection_lost_in_the_middle_of_a_streamed_reply_is_told_to_its_sink_once() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => {
            s.reply("$1000\r\nabc");
            s.close();
        }
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let (h, told) = Bulk::new();
    c.get("k", h);
    let err = wait_outcome(&told).unwrap_err();
    assert!(matches!(err, RedisError::ConnectionLost(_)), "{err:?}");
    assert_eq!(told.lock().unwrap().bytes, 3, "what arrived was delivered");
    assert!(!told.lock().unwrap().ended);
    // And the next command dials afresh.
    call!(|cb| c.ping(cb)).unwrap();
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_sink_may_close_the_client_from_inside_its_own_callback() {
    // The reactor is inside the sink when it calls close(), which ends the very
    // command it is running: that must be deferred until the call returns, not
    // wait for the sink to be free.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "GET" => s.stream("$1048576\r\n", 1024 * 1024, "\r\n"),
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    struct Closer {
        told: Shared,
        client: Arc<Mutex<Option<RedisClient>>>,
    }
    impl BulkHandler for Closer {
        fn chunk(&mut self, data: &[u8]) -> Flow {
            let mut t = self.told.lock().unwrap();
            t.chunks += 1;
            t.bytes += data.len();
            if t.chunks == 2 {
                if let Some(c) = self.client.lock().unwrap().as_ref() {
                    c.close();
                }
            }
            Flow::Continue
        }
        fn finished(&mut self, outcome: Result<(), RedisError>) {
            self.told.lock().unwrap().outcome = Some(outcome);
        }
    }
    let told: Shared = Arc::default();
    let cell: Arc<Mutex<Option<RedisClient>>> = Arc::new(Mutex::new(Some(c.clone())));
    c.get("k", Closer { told: Arc::clone(&told), client: Arc::clone(&cell) });
    let err = wait_outcome(&told).unwrap_err();
    assert_eq!(err, RedisError::Closed, "{err:?}");
    // And once it is closed, later commands fail the same way.
    assert_eq!(call!(|cb| c.ping(cb)).unwrap_err(), RedisError::Closed);
    cell.lock().unwrap().take();
    rt.shutdown();
    server.rt.shutdown();
}

// ---- streamed arguments ----

/// A source of `left` bytes that gives at most `step` at a time, and can be made
/// to have nothing for a while.
struct Source {
    left: u64,
    step: usize,
    byte: u8,
    /// Say `Pending` once, at this many bytes from the end, and wake from another thread.
    stall_at: Option<u64>,
    /// Fail with this when this many bytes are left.
    fail_at: Option<(u64, RedisError)>,
    /// Give the next piece only after waiting this long (by saying Pending and waking).
    pace: Option<Duration>,
    ready: Arc<AtomicUsize>,
    waker: Option<SourceWaker>,
}

impl Source {
    fn new(len: u64) -> Self {
        Self {
            left: len,
            step: 64 * 1024,
            byte: b'a',
            stall_at: None,
            fail_at: None,
            pace: None,
            ready: Arc::default(),
            waker: None,
        }
    }
}

impl ArgSource for Source {
    fn read(&mut self, out: &mut [u8], ctl: &mut SourceCtl<'_>) -> SourceRead {
        if let Some((at, e)) = &self.fail_at {
            if self.left <= *at {
                return SourceRead::Failed(e.clone());
            }
        }
        if self.stall_at.is_some_and(|at| self.left <= at) {
            // Nothing yet: wake the connection from another thread in a while.
            self.stall_at = None;
            let waker = ctl.waker();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(150));
                waker.wake();
            });
            return SourceRead::Pending;
        }
        if let Some(pace) = self.pace {
            // One piece per wake: the connection is kept waiting between them.
            if self.ready.swap(0, Ordering::SeqCst) == 0 {
                let waker = ctl.waker();
                self.waker = Some(waker.clone());
                let ready = Arc::clone(&self.ready);
                thread::spawn(move || {
                    thread::sleep(pace);
                    ready.store(1, Ordering::SeqCst);
                    waker.wake();
                });
                return SourceRead::Pending;
            }
        }
        let n = (self.left as usize).min(out.len()).min(self.step);
        out[..n].fill(self.byte);
        self.left -= n as u64;
        SourceRead::Data(n)
    }
}

fn value_seen(w: &[Vec<u8>]) -> (usize, bool) {
    let v = &w[2];
    (v.len(), v.iter().all(|b| *b == b'a'))
}

#[test]
fn a_streamed_argument_goes_out_in_order_with_what_was_sent_behind_it() {
    // The value takes a pause in the middle; a PING sent while it is being written
    // must not overtake it, and its reply comes after the SET's.
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let seen = Arc::clone(&log);
    let server = serve(move |s, w| {
        let name = name_of(w);
        match name.as_str() {
            "HELLO" => s.reply(HELLO_OK),
            "SET" => {
                let (len, pure) = value_seen(w);
                seen.lock().unwrap().push(format!("SET {len} {pure}"));
                s.reply("+OK\r\n");
            }
            "PING" => {
                seen.lock().unwrap().push("PING".into());
                s.reply("+PONG\r\n");
            }
            _ => s.reply("+OK\r\n"),
        }
    });
    let (rt, c) = client(&server, |c| c);
    let mut source = Source::new(3 * 1024 * 1024);
    source.stall_at = Some(1024 * 1024);
    let command = Command::new("SET").arg("k").arg_stream(StreamArg::once(3 * 1024 * 1024, source));
    let (tx, rx) = mpsc::channel();
    let txa = tx.clone();
    c.send(&command, move |r| txa.send(("set", r)).unwrap());
    c.send(&Command::new("PING"), move |r| tx.send(("ping", r)).unwrap());
    let first = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let second = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    assert_eq!(first.0, "set");
    assert!(first.1.is_ok(), "{:?}", first.1);
    assert_eq!(second.0, "ping");
    assert!(second.1.is_ok());
    assert_eq!(*log.lock().unwrap(), vec!["SET 3145728 true".to_string(), "PING".to_string()]);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_source_that_cannot_open_fails_its_command_and_nothing_of_it_is_written() {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        log.lock().unwrap().push(name_of(w));
        match name_of(w).as_str() {
            "HELLO" => s.reply(HELLO_OK),
            _ => s.reply("+OK\r\n"),
        }
    });
    let (rt, c) = client(&server, |c| c);
    let arg = StreamArg::from_fn(10, || Err(RedisError::Unexpected("no such file".into())));
    let err = call!(|cb| c.send(&Command::new("SET").arg("k").arg_stream(arg), cb)).unwrap_err();
    assert_eq!(err, RedisError::Unexpected("no such file".into()));
    // The connection is untouched, and the server never heard of the command.
    call!(|cb| c.send(&Command::new("PING"), cb)).unwrap();
    assert_eq!(*seen.lock().unwrap(), vec!["HELLO".to_string(), "PING".to_string()]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_one_shot_source_is_sent_once_and_never_short() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        _ => s.reply("+OK\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let command = Command::new("SET").arg("k").arg_stream(StreamArg::once(1000, Source::new(1000)));
    call!(|cb| c.send(&command, cb)).unwrap();
    // The same command again: its source is gone.
    let err = call!(|cb| c.send(&command, cb)).unwrap_err();
    assert_eq!(err, RedisError::NotRepeatable);
    call!(|cb| c.send(&Command::new("PING"), cb)).unwrap();
    assert_eq!(server.connections.load(Ordering::SeqCst), 1, "refusing it cost no connection");
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_source_that_fails_part_way_closes_the_connection_and_the_next_command_redials() {
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "SET" => {} // never answered: it never arrives whole
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| c);
    let mut source = Source::new(1024 * 1024);
    source.fail_at = Some((512 * 1024, RedisError::Unexpected("the file went away".into())));
    let command = Command::new("SET").arg("k").arg_stream(StreamArg::once(1024 * 1024, source));
    let (tx, rx) = mpsc::channel();
    let txa = tx.clone();
    c.send(&command, move |r| txa.send(("set", r)).unwrap());
    // Pipelined behind it: part of the SET is on the wire, so this cannot go.
    c.send(&Command::new("PING"), move |r| tx.send(("ping", r)).unwrap());
    let mut got: Vec<_> = (0..2).map(|_| rx.recv_timeout(Duration::from_secs(10)).unwrap()).collect();
    got.sort_by_key(|(n, _)| *n);
    assert_eq!(got[1].1.clone().unwrap_err(), RedisError::Unexpected("the file went away".into()), "{got:?}");
    assert!(matches!(got[0].1, Err(RedisError::ConnectionLost(_))), "{got:?}");
    call!(|cb| c.send(&Command::new("PING"), cb)).expect("the next command dials again");
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn an_upload_is_timed_by_progress_and_the_health_check_leaves_it_alone() {
    // 20 pieces, 80 ms apart: 1.6 s in all, to a client with a 300 ms command
    // timeout and a 200 ms health check.
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => s.reply(HELLO_OK),
        "SET" => s.reply("+OK\r\n"),
        _ => s.reply("+PONG\r\n"),
    });
    let (rt, c) = client(&server, |c| {
        c.command_timeout(Some(Duration::from_millis(300))).ping_interval(Some(Duration::from_millis(200)))
    });
    let mut source = Source::new(20 * 1000);
    source.step = 1000;
    source.pace = Some(Duration::from_millis(80));
    let started = Instant::now();
    let command = Command::new("SET").arg("k").arg_stream(StreamArg::once(20 * 1000, source));
    call!(|cb| c.send(&command, cb)).unwrap();
    assert!(started.elapsed() > Duration::from_millis(1200), "{:?}", started.elapsed());
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);

    // An upload that stops is a timeout, and the half-written command costs the connection.
    let mut stalled = Source::new(1000);
    stalled.stall_at = Some(1000);
    stalled.pace = Some(Duration::from_secs(60));
    let command = Command::new("SET").arg("k").arg_stream(StreamArg::once(1000, stalled));
    let started = Instant::now();
    let err = call!(|cb| c.send(&command, cb)).unwrap_err();
    assert_eq!(err, RedisError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    call!(|cb| c.send(&Command::new("PING"), cb)).expect("the next command dials again");
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn a_streamed_argument_may_be_first_last_empty_or_beside_large_ones_in_memory() {
    let seen: Arc<Mutex<Vec<Vec<usize>>>> = Arc::default();
    let log = Arc::clone(&seen);
    let server = serve(move |s, w| {
        if name_of(w) == "HELLO" {
            return s.reply(HELLO_OK);
        }
        log.lock().unwrap().push(w.iter().map(Vec::len).collect());
        s.reply("+OK\r\n");
    });
    let (rt, c) = client(&server, |c| c);
    let big = vec![b'm'; 2 * 1024 * 1024];
    let cases: Vec<Command> = vec![
        Command::new("A").arg_stream(StreamArg::from_fn(5, || Ok(Box::new(Source::new(5))))),
        Command::new("B").arg("x").arg_stream(StreamArg::from_fn(0, || Ok(Box::new(Source::new(0))))).arg("y"),
        Command::new("C").arg(&big).arg_stream(StreamArg::from_fn(70_000, || Ok(Box::new(Source::new(70_000))))).arg(&big),
    ];
    for command in &cases {
        call!(|cb| c.send(command, cb)).unwrap();
    }
    assert_eq!(
        *seen.lock().unwrap(),
        vec![vec![1, 5], vec![1, 1, 0, 1], vec![1, 2 * 1024 * 1024, 70_000, 2 * 1024 * 1024]]
    );
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

// ---- a server that falls behind ----

/// A server that answers `HELLO` and then reads nothing until told to.
fn stalling_server() -> (Server, mpsc::Sender<()>) {
    let (resume, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(Some(gate));
    let server = serve(move |s, w| match name_of(w).as_str() {
        "HELLO" => {
            s.reply(HELLO_OK);
            // A connection made after the first is served at once.
            let Some(gate) = gate.lock().unwrap().take() else { return };
            s.endpoint.pause_read();
            let handle = s.endpoint.handle();
            thread::spawn(move || {
                let _ = gate.recv_timeout(Duration::from_secs(60));
                handle.with_endpoint(|ep| ep.resume_read());
            });
        }
        "PING" => s.reply("+PONG\r\n"),
        _ => s.reply("+OK\r\n"),
    });
    (server, resume)
}

fn set_command(value: &[u8]) -> Command {
    Command::new("SET").arg("k").arg(value)
}

/// Commands that go out a few at a time, to a server that has stopped reading,
/// wait in the client: they are not piled into the connection until it is
/// closed for running past its outbound limit.
#[test]
fn a_server_that_stops_reading_does_not_cost_the_connection() {
    let (server, resume) = stalling_server();
    let (rt, c) = client(&server, |c| c.command_timeout(None));
    // The reply to HELLO is all the server reads for now.
    while !c.is_ready() {
        thread::sleep(Duration::from_millis(5));
    }
    let value = vec![b'v'; 1024];
    let (tx, rx) = mpsc::channel();
    const BURSTS: usize = 300;
    const BURST: usize = 32;
    for _ in 0..BURSTS {
        for _ in 0..BURST {
            let tx = tx.clone();
            c.send(&set_command(&value), move |r| tx.send(r).unwrap());
        }
        thread::sleep(Duration::from_millis(1));
    }
    resume.send(()).unwrap();
    for i in 0..BURSTS * BURST {
        let r = rx.recv_timeout(Duration::from_secs(20)).expect("every command is answered");
        assert!(r.is_ok(), "command {i}: {r:?}");
    }
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

/// Past `max_pending_bytes` a command is refused unsent, the connection
/// carries on, and whoever waits is called when replies have made room.
#[test]
fn the_bytes_waiting_are_bounded_and_a_producer_is_told_when_there_is_room() {
    const BOUND: usize = 64 * 1024;
    let (server, resume) = stalling_server();
    let (rt, c) = client(&server, |c| c.command_timeout(None).max_pending_bytes(BOUND));
    while !c.is_ready() {
        thread::sleep(Duration::from_millis(5));
    }
    let value = vec![b'v'; 1024];
    let (tx, rx) = mpsc::channel();
    let mut accepted = 0;
    while c.write_room() > 0 {
        let tx = tx.clone();
        c.send(&set_command(&value), move |r| tx.send(r).unwrap());
        accepted += 1;
        assert!(accepted <= BOUND / 1024, "nothing bounds what is taken");
    }
    // Each command counts its own length and a fixed allowance.
    assert!((40..=52).contains(&accepted), "{accepted}");
    assert_eq!(call!(|cb| c.send(&set_command(&value), cb)).unwrap_err(), RedisError::Overloaded);

    let (woken_tx, woken) = mpsc::channel();
    let c2 = c.clone();
    c.on_writable(move || woken_tx.send(c2.write_room()).unwrap());
    assert!(woken.recv_timeout(Duration::from_millis(200)).is_err(), "there is no room yet");
    resume.send(()).unwrap();
    let room = woken.recv_timeout(Duration::from_secs(10)).expect("told there is room");
    assert!(room >= BOUND / 2, "{room}");
    for _ in 0..accepted {
        rx.recv_timeout(Duration::from_secs(10)).unwrap().expect("accepted and answered");
    }
    assert_eq!(c.write_room(), BOUND);
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

/// Send while there is room, then ask to be called: nothing is refused.
fn publish(c: RedisClient, mut left: usize, done: mpsc::Sender<Result<(), RedisError>>) {
    while left > 0 && c.write_room() > 0 {
        let done = done.clone();
        c.send(&set_command(&[b'v'; 1024]), move |r| done.send(r.map(|_| ())).unwrap());
        left -= 1;
    }
    if left > 0 {
        let again = c.clone();
        c.on_writable(move || publish(again, left, done));
    }
}

#[test]
fn a_producer_paced_by_room_is_never_refused() {
    const COMMANDS: usize = 20_000;
    let (server, resume) = stalling_server();
    let (rt, c) = client(&server, |c| c.command_timeout(None).max_pending_bytes(64 * 1024));
    let (tx, rx) = mpsc::channel();
    // Before the connection is up, so that the first of it waits for that.
    publish(c.clone(), COMMANDS, tx);
    thread::sleep(Duration::from_millis(100));
    resume.send(()).unwrap();
    for i in 0..COMMANDS {
        let r = rx.recv_timeout(Duration::from_secs(20)).expect("every command is answered");
        assert!(r.is_ok(), "command {i}: {r:?}");
    }
    c.close();
    rt.shutdown();
    server.rt.shutdown();
}

#[test]
fn an_open_transaction_is_let_finish_and_closing_calls_those_waiting() {
    let (server, _resume) = stalling_server();
    let (rt, c) = client(&server, |c| c.command_timeout(None).max_pending_bytes(1024));
    while !c.is_ready() {
        thread::sleep(Duration::from_millis(5));
    }
    let (tx, rx) = mpsc::channel();
    let send = |command: Command| {
        let tx = tx.clone();
        c.send(&command, move |r| tx.send(r).unwrap());
    };
    send(Command::new("MULTI"));
    for _ in 0..20 {
        send(set_command(b"inside"));
    }
    send(Command::new("EXEC"));
    assert!(rx.try_recv().is_err(), "none of the transaction is refused");
    assert_eq!(c.write_room(), 0);
    assert_eq!(call!(|cb| c.send(&set_command(b"after"), cb)).unwrap_err(), RedisError::Overloaded);

    let (woken_tx, woken) = mpsc::channel();
    c.on_writable(move || woken_tx.send(()).unwrap());
    c.close();
    woken.recv_timeout(Duration::from_secs(5)).expect("closing calls those waiting");
    assert_eq!(c.write_room(), 0);
    rt.shutdown();
    server.rt.shutdown();
}
