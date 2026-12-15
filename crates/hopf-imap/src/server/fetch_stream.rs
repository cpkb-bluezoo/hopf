// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! The response to a FETCH as a [`Read`], so that it can be sent at the pace
//! the connection takes it.
//!
//! The messages a FETCH matches are visited one at a time as the reader is
//! asked for more. Each message is planned under the mailbox's lock (its
//! flags, its sizes, and a reader on the content of any section that is
//! asked for), and the lock is let go before any of it is read, so that
//! neither a slow peer nor a large message holds the mailbox, or a storage
//! thread, or more than a block of memory.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hopf_mailbox::{Flag, MessageSet};

use crate::server::control::MailboxBundle;
use crate::server::fetch_format::{plan_fetch_attrs, FetchItem, FetchPiece, FetchStream};

/// What a FETCH asks for, as it is carried to a storage thread.
pub(crate) struct FetchRequest {
    pub items: Vec<FetchItem>,
    pub set: MessageSet,
    pub by_uid: bool,
    pub changed_since: Option<u64>,
    /// The items read a body without PEEK, so that a message is marked seen.
    pub set_seen: bool,
}

pub(crate) struct FetchSource {
    bundle: Arc<Mutex<MailboxBundle>>,
    request: FetchRequest,
    /// The next sequence number to look at.
    next: u32,
    /// How many messages there were when the FETCH began.
    count: Option<u32>,
    /// What is left of the message being sent.
    pieces: std::vec::IntoIter<FetchPiece>,
    bytes: Vec<u8>,
    at: usize,
    stream: Option<FetchStream>,
    left: u64,
    /// Part of a message has been given, and the rest is still to come.
    in_message: bool,
    /// Set when the reply stopped in the middle of a message, which leaves
    /// the peer with a literal that is not complete: all that can be done is
    /// to close the connection.
    broken: Arc<AtomicBool>,
    /// An error that came after some bytes had been given.
    failed: Option<io::Error>,
}

impl FetchSource {
    pub(crate) fn new(bundle: Arc<Mutex<MailboxBundle>>, request: FetchRequest, broken: Arc<AtomicBool>) -> Self {
        Self {
            bundle,
            request,
            next: 1,
            count: None,
            pieces: Vec::new().into_iter(),
            bytes: Vec::new(),
            at: 0,
            stream: None,
            left: 0,
            in_message: false,
            broken,
            failed: None,
        }
    }

    /// Plan the next message the FETCH matches. `Ok(false)` once there are
    /// no more.
    fn plan_next(&mut self) -> Result<bool, String> {
        let mut g = self.bundle.lock().unwrap();
        let read_only = g.read_only;
        let mb = g.mailbox.as_mut().ok_or_else(|| "no mailbox".to_string())?;
        let count = match self.count {
            Some(c) => c,
            None => {
                let c = mb.message_count().map_err(|e| e.to_string())?;
                self.count = Some(c);
                c
            }
        };
        let last = count as u64;
        let req = &self.request;
        while self.next <= count {
            let seq = self.next;
            self.next += 1;
            let uid = mb.uid(seq).map_err(|e| e.to_string())?;
            let matched = if req.by_uid {
                req.set.contains(uid, last.max(uid))
            } else {
                req.set.contains(seq as u64, last)
            };
            if !matched {
                continue;
            }
            let mut modseq = mb.modseq(seq).unwrap_or(0);
            if let Some(since) = req.changed_since {
                // Only include messages the backend reports as changed.
                // If modseq is unsupported (0), skip rather than lie.
                if modseq == 0 || modseq <= since {
                    continue;
                }
            }
            let mut flags = mb.flags(seq).map_err(|e| e.to_string())?;
            let keywords = mb.keywords(seq).unwrap_or_default();
            let size = mb
                .messages()
                .ok()
                .and_then(|m| m.into_iter().find(|d| d.message_number == seq).map(|d| d.size))
                .unwrap_or(0);
            // Fetching a body without PEEK marks the message seen, and the
            // client is told (RFC 9051 §6.4.5): the reply carries the flags
            // and modification sequence as they are after the change.
            let mut seen_just_now = false;
            if req.set_seen && !read_only && !flags.contains(&Flag::Seen) {
                let mut seen = BTreeSet::new();
                seen.insert(Flag::Seen);
                if mb.set_flags(seq, &seen, true).is_ok() {
                    seen_just_now = true;
                    flags = mb.flags(seq).unwrap_or(flags);
                    modseq = mb.modseq(seq).unwrap_or(modseq);
                }
            }
            let announce_flags: Vec<FetchItem>;
            let wanted: &[FetchItem] =
                if seen_just_now && !req.items.iter().any(|i| matches!(i, FetchItem::Flags)) {
                    announce_flags = req.items.iter().cloned().chain(std::iter::once(FetchItem::Flags)).collect();
                    &announce_flags
                } else {
                    &req.items
                };
            let modseq_opt = if modseq > 0 { Some(modseq) } else { None };
            let email_id = mb.email_id(seq).ok().flatten();

            let mut pieces = plan_fetch_attrs(
                mb.as_mut(),
                wanted,
                seq,
                uid,
                size,
                &flags,
                &keywords,
                req.by_uid,
                modseq_opt,
                email_id.as_deref(),
            )
            .map_err(|e| e.to_string())?;
            let head = format!("* {seq} FETCH ").into_bytes();
            match pieces.first_mut() {
                Some(FetchPiece::Bytes(first)) => {
                    first.splice(0..0, head);
                }
                _ => pieces.insert(0, FetchPiece::Bytes(head)),
            }
            match pieces.last_mut() {
                Some(FetchPiece::Bytes(last)) => last.extend_from_slice(b"\r\n"),
                _ => pieces.push(FetchPiece::Bytes(b"\r\n".to_vec())),
            }
            self.pieces = pieces.into_iter();
            self.in_message = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// An error: given at once if nothing has been given by this call, so
    /// that what was read is not lost, else on the next.
    fn fail(&mut self, given: usize, e: io::Error) -> io::Result<usize> {
        if self.in_message {
            self.broken.store(true, Ordering::Relaxed);
        }
        if given > 0 {
            self.failed = Some(e);
            Ok(given)
        } else {
            Err(e)
        }
    }
}

impl Read for FetchSource {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(e) = self.failed.take() {
            return Err(e);
        }
        let mut n = 0;
        while n < buf.len() {
            if self.at < self.bytes.len() {
                let take = (self.bytes.len() - self.at).min(buf.len() - n);
                buf[n..n + take].copy_from_slice(&self.bytes[self.at..self.at + take]);
                self.at += take;
                n += take;
                continue;
            }
            if let Some(stream) = self.stream.as_mut() {
                let want = (buf.len() - n).min(self.left as usize);
                match stream.read(&mut buf[n..n + want]) {
                    Ok(0) => {
                        let e = io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "a message is shorter than its size",
                        );
                        return self.fail(n, e);
                    }
                    Ok(k) => {
                        n += k;
                        self.left -= k as u64;
                        if self.left == 0 {
                            self.stream = None;
                        }
                    }
                    Err(e) => return self.fail(n, e),
                }
                continue;
            }
            match self.pieces.next() {
                Some(FetchPiece::Bytes(bytes)) => {
                    self.bytes = bytes;
                    self.at = 0;
                }
                Some(FetchPiece::Stream(stream)) => {
                    self.left = stream.declared;
                    self.stream = Some(stream);
                }
                None => {
                    self.in_message = false;
                    match self.plan_next() {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(e) => return self.fail(n, io::Error::other(e)),
                    }
                }
            }
        }
        Ok(n)
    }
}
