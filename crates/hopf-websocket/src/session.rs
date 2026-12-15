// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Outbound WebSocket frame helpers into a byte buffer.

use std::sync::Arc;

use hopf_core::{Bytes, ConnHandle};

use crate::frame::{write_frame, Opcode, WsRole};

/// The longest frame header: 2 bytes, an 8-byte length and a 4-byte mask.
const MAX_HEADER: usize = 14;

/// What a connection's sending side has to remember between calls: how much
/// the transport can take, whether a fragmented message is open, and whether
/// the handler is waiting for room.
#[derive(Debug)]
pub(crate) struct WsFlow {
    /// What the transport can take now. Unbounded until it says.
    room: usize,
    /// The opcode of the message being sent in fragments, if one is open.
    open: Option<Opcode>,
    /// The handler has more to send than there was room for.
    wanted: bool,
}

impl WsFlow {
    pub(crate) fn new() -> Self {
        Self { room: usize::MAX, open: None, wanted: false }
    }

    pub(crate) fn set_room(&mut self, room: usize) {
        self.room = room;
    }

    pub(crate) fn wanted(&self) -> bool {
        self.wanted
    }

    /// Whether the handler is waiting and there is room for it now, to
    /// clear the wait if so. `queued` is what has been written already.
    pub(crate) fn take_wanted(&mut self, queued: usize) -> bool {
        if self.wanted && self.room.saturating_sub(queued) > MAX_HEADER {
            self.wanted = false;
            true
        } else {
            false
        }
    }
}

/// Mutable session for sending frames on an established WebSocket.
///
/// A message is sent whole with [`send_text`](Self::send_text) or
/// [`send_binary`](Self::send_binary), which take no notice of the room, or
/// in fragments, at the peer's pace, with
/// [`send_text_part`](Self::send_text_part) and
/// [`send_binary_part`](Self::send_binary_part).
pub struct WsSession<'a> {
    out: &'a mut Vec<u8>,
    role: WsRole,
    flow: &'a mut WsFlow,
}

impl<'a> WsSession<'a> {
    pub(crate) fn new(out: &'a mut Vec<u8>, role: WsRole, flow: &'a mut WsFlow) -> Self {
        Self { out, role, flow }
    }

    /// How many bytes the transport can still take now, counting what this
    /// session has already written. It says nothing about control frames,
    /// which are always written.
    pub fn write_room(&self) -> usize {
        self.flow.room.saturating_sub(self.out.len())
    }

    /// Ask for [`WsEventHandler::writable`](crate::WsEventHandler::writable)
    /// to be called once there is room. A part that was not wholly taken
    /// asks for it already.
    pub fn on_writable(&mut self) {
        self.flow.wanted = true;
    }

    /// Send as much of `data` as there is room for as the next fragment of
    /// a text message, and leave the rest in `data`. `fin` says that this
    /// is the end of the message once `data` has all been sent. A part
    /// that was not wholly taken asks to be called again through
    /// [`WsEventHandler::writable`](crate::WsEventHandler::writable).
    ///
    /// Only control frames may be sent between the parts of a message. A
    /// split between two parts may fall inside a UTF-8 sequence; the
    /// message is what must be valid.
    pub fn send_text_part(&mut self, data: &mut Bytes, fin: bool) {
        self.send_part(Opcode::Text, data, fin);
    }

    /// Like [`send_text_part`](Self::send_text_part), for a binary message.
    pub fn send_binary_part(&mut self, data: &mut Bytes, fin: bool) {
        self.send_part(Opcode::Binary, data, fin);
    }

    fn send_part(&mut self, kind: Opcode, data: &mut Bytes, fin: bool) {
        if let Some(open) = self.flow.open {
            debug_assert_eq!(open, kind, "a fragmented message of the other kind is open");
        }
        let room = self.write_room();
        if room <= MAX_HEADER {
            // Not even a header fits. Nothing is taken, and an empty final
            // part waits as well.
            if !data.is_empty() || fin {
                self.flow.wanted = true;
            }
            return;
        }
        let n = data.len().min(room - MAX_HEADER);
        let last = fin && n == data.len();
        if n == 0 && !last {
            return;
        }
        let part = data.split_to(n);
        let opcode = self.flow.open.map_or(kind, |_| Opcode::Continuation);
        write_frame(self.out, last, opcode, client_mask(self.role), &part);
        self.flow.open = if last { None } else { Some(kind) };
        if !data.is_empty() {
            self.flow.wanted = true;
        }
    }

    /// Send a text message (single frame, FIN set).
    pub fn send_text(&mut self, text: &str) {
        write_text(self.out, self.role, text);
    }

    /// Send a binary message (single frame, FIN set).
    pub fn send_binary(&mut self, data: &[u8]) {
        write_binary(self.out, self.role, data);
    }

    /// Send a ping.
    pub fn send_ping(&mut self, payload: &[u8]) {
        write_ping(self.out, self.role, payload);
    }

    /// Send a pong.
    pub fn send_pong(&mut self, payload: &[u8]) {
        write_pong(self.out, self.role, payload);
    }

    /// Send a close frame.
    pub fn send_close(&mut self, code: u16, reason: &str) {
        write_close(self.out, self.role, code, reason);
    }

    /// Send a Close with empty payload (no status code on the wire).
    ///
    /// Used when echoing a peer Close that itself had no code (RFC 6455 §5.5.1).
    /// Do not put 1005 in a Close frame — that code is reserved for local use.
    pub fn send_close_empty(&mut self) {
        write_close_empty(self.out, self.role);
    }

    /// Role of this endpoint.
    pub fn role(&self) -> WsRole {
        self.role
    }

    /// Access the outbound buffer (advanced).
    pub fn out_mut(&mut self) -> &mut Vec<u8> {
        self.out
    }
}

/// Write a text frame.
pub fn write_text(out: &mut Vec<u8>, role: WsRole, text: &str) {
    let mask = client_mask(role);
    write_frame(out, true, Opcode::Text, mask, text.as_bytes());
}

/// Write a binary frame.
pub fn write_binary(out: &mut Vec<u8>, role: WsRole, data: &[u8]) {
    let mask = client_mask(role);
    write_frame(out, true, Opcode::Binary, mask, data);
}

/// Write a ping frame.
pub fn write_ping(out: &mut Vec<u8>, role: WsRole, payload: &[u8]) {
    let mask = client_mask(role);
    write_frame(out, true, Opcode::Ping, mask, payload);
}

/// Write a pong frame.
pub fn write_pong(out: &mut Vec<u8>, role: WsRole, payload: &[u8]) {
    let mask = client_mask(role);
    write_frame(out, true, Opcode::Pong, mask, payload);
}

/// Write a close frame with status code and UTF-8 reason.
pub fn write_close(out: &mut Vec<u8>, role: WsRole, code: u16, reason: &str) {
    let mut payload = Vec::with_capacity(2 + reason.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(reason.as_bytes());
    let mask = client_mask(role);
    write_frame(out, true, Opcode::Close, mask, &payload);
}

/// Write a Close frame with an empty payload (no status code).
pub fn write_close_empty(out: &mut Vec<u8>, role: WsRole) {
    let mask = client_mask(role);
    write_frame(out, true, Opcode::Close, mask, &[]);
}

/// Wrap `conn` so every [`ConnHandle::send`] first frames the payload as a
/// WebSocket binary message for `role`, instead of writing it straight to
/// the raw transport (which would land on the wire unframed and corrupt the
/// WebSocket stream). Use this — not the raw `conn` handed to
/// [`crate::WsEventHandlerFactory::create`] / [`crate::WsEventHandler::opened`]
/// — for any `ConnHandle` given to code that delivers asynchronously from
/// another connection or thread (e.g. a pub/sub fan-out); synchronous
/// replies from within a `WsEventHandler` callback should keep using
/// [`WsSession::send_binary`] instead, which is already correctly framed.
pub fn framed_ws_conn_handle(conn: &ConnHandle, role: WsRole) -> ConnHandle {
    conn.framed(Arc::new(move |data: Vec<u8>| {
        let mut out = Vec::new();
        write_binary(&mut out, role, &data);
        out
    }))
}

fn client_mask(role: WsRole) -> Option<[u8; 4]> {
    match role {
        WsRole::Client => {
            let mut m = [0u8; 4];
            getrandom::getrandom(&mut m).expect("getrandom");
            Some(m)
        }
        WsRole::Server => None,
    }
}
