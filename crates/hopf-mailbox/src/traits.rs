// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Core mailbox traits (IMAP-level).

use std::collections::{BTreeMap, BTreeSet};
use std::time::SystemTime;

use crate::error::MailboxResult;
use crate::flag::Flag;
use crate::search::SearchCriteria;

/// Lightweight message metadata.
#[derive(Clone, Debug)]
pub struct MessageDescriptor {
    /// 1-based sequence number.
    pub message_number: u32,
    /// Size in octets.
    pub size: u64,
    /// Persistent unique id (POP UIDL string / Maildir base name / mbox MD5).
    pub unique_id: String,
    /// IMAP UID when known.
    pub uid: Option<u64>,
}

/// IMAP LIST / LSUB attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MailboxAttribute {
    /// `\Noinferiors`
    NoInferiors,
    /// `\Noselect`
    NoSelect,
    /// `\Marked`
    Marked,
    /// `\Unmarked`
    Unmarked,
    /// `\HasChildren`
    HasChildren,
    /// `\HasNoChildren`
    HasNoChildren,
}

/// LIST row.
#[derive(Clone, Debug)]
pub struct MailboxInfo {
    /// Mailbox name (IMAP form).
    pub name: String,
    /// Attributes.
    pub attributes: BTreeSet<MailboxAttribute>,
}

/// IMAP STATUS snapshot (RFC 9051 §6.3.11).
///
/// `unseen` is the 1-based sequence number of the first message without
/// `\Seen` (0 if none), matching the STATUS UNSEEN item.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MailboxStatus {
    /// MESSAGES — total accessible messages.
    pub messages: u32,
    /// RECENT — count of messages with `\Recent`.
    pub recent: u32,
    /// UNSEEN — number of messages without `\Seen` (RFC 9051 §6.3.11's
    /// STATUS item). Not the first unseen sequence number: that is
    /// SELECT's `[UNSEEN n]` response code, in [`Self::first_unseen`].
    pub unseen: u32,
    /// Sequence number of the first message without `\Seen`, or 0 when
    /// every message is seen — for SELECT's `[UNSEEN n]` response code.
    pub first_unseen: u32,
    /// UIDNEXT.
    pub uid_next: u64,
    /// UIDVALIDITY.
    pub uid_validity: u64,
    /// HIGHESTMODSEQ (0 when CONDSTORE is unsupported).
    pub highest_modseq: u64,
}

/// A message opened by [`Mailbox::open_reader`].
pub type MessageStream = Box<dyn std::io::Read + Send>;

/// Callback for a backend-driven streaming read — see [`Mailbox::read_message`].
///
/// The backend owns the read loop and calls these synchronously, in order,
/// entirely within one [`Mailbox::read_message`] call: `start_message`
/// once, `message_content` zero or more times, `end_message` once.
pub trait MessageReadCallback {
    /// Called once, before any content. `size` is the message's total
    /// octet count (every current backend already tracks this in its
    /// message metadata, so it costs nothing to report up front).
    fn start_message(&mut self, size: u64) {
        let _ = size;
    }

    /// Called with each chunk of RFC 822 bytes, in order. Return `false` to
    /// stop the read early (e.g. a closed destination connection, or a
    /// body search that already found its match) — `end_message` still
    /// runs afterward.
    fn message_content(&mut self, chunk: &[u8]) -> bool;

    /// Called once after the last chunk, whether the read ran to
    /// completion or was stopped early by `message_content` returning
    /// `false`.
    fn end_message(&mut self) {}
}

/// Single mailbox (folder) — full IMAP surface.
///
/// All methods are blocking. **Indexing and [`search`](Self::search) must run
/// on the Runtime storage pool**, never on a reactor thread.
pub trait Mailbox: Send {
    /// Close; when `expunge` is true, permanently remove `\Deleted` messages.
    fn close(&mut self, expunge: bool) -> MailboxResult<()>;
    /// Mailbox name (typically `INBOX`).
    fn name(&self) -> &str;

    /// Opened read-only?
    fn is_read_only(&self) -> bool {
        false
    }

    /// Accessible message count (includes `\Deleted` / session marks until
    /// expunge — IMAP sequence model).
    fn message_count(&self) -> MailboxResult<u32>;

    /// Reconcile this open handle with on-disk state (e.g. Maildir `new/`→`cur/`
    /// and flag renames from other writers). Default is a no-op.
    ///
    /// IMAP IDLE calls this before diffing EXISTS / EXPUNGE / FLAGS so
    /// concurrent updates become visible without a reselect.
    fn refresh(&mut self) -> MailboxResult<()> {
        Ok(())
    }

    /// Total size in octets (all sequence numbers, including deleted).
    fn mailbox_size(&self) -> MailboxResult<u64>;

    /// POP STAT count: messages not marked deleted in this session.
    fn undeleted_message_count(&self) -> MailboxResult<u32> {
        let n = self.message_count()?;
        let mut c = 0u32;
        for i in 1..=n {
            if !self.is_deleted(i)? {
                c += 1;
            }
        }
        Ok(c)
    }

    /// POP STAT size: octets of messages not session-deleted.
    fn undeleted_mailbox_size(&self) -> MailboxResult<u64> {
        let mut total = 0u64;
        for m in self.messages()? {
            if !self.is_deleted(m.message_number)? {
                total += m.size;
            }
        }
        Ok(total)
    }

    /// Enumerate message descriptors in sequence order.
    fn messages(&self) -> MailboxResult<Vec<MessageDescriptor>>;

    /// Stream RFC 822 bytes for `message_number` to `callback`, which is
    /// invoked synchronously — `start_message`, then `message_content` one
    /// or more times, then `end_message` — entirely within this call.
    ///
    /// This is the only way to read message content: there is no method
    /// that returns or accepts a whole message as one buffer. A caller that
    /// genuinely needs the whole thing (typically only tests) implements a
    /// [`MessageReadCallback`] that accumulates chunks itself.
    fn read_message(
        &mut self,
        message_number: u32,
        callback: &mut dyn MessageReadCallback,
    ) -> MailboxResult<()>;

    /// Open `message_number` for reading, to be read from at the pace of
    /// whoever has it. It returns the same bytes [`read_message`](Self::read_message)
    /// gives, but the reader holds nothing of the mailbox: it can be read on
    /// another thread, a block at a time, while the mailbox is used for
    /// something else, and read only as fast as its output is taken. A
    /// message that is then changed or expunged is read as it was when opened.
    ///
    /// Opening may block, and so may reading, so both belong on the storage
    /// pool. Use it to send a message to a peer that may read slowly.
    fn open_reader(&mut self, message_number: u32) -> MailboxResult<MessageStream>;

    /// Unique id string for sequence number.
    fn unique_id(&self, message_number: u32) -> MailboxResult<String>;

    /// IMAP UID for sequence number.
    fn uid(&self, message_number: u32) -> MailboxResult<u64>;

    /// UIDVALIDITY.
    fn uid_validity(&self) -> u64;

    /// UIDNEXT.
    fn uid_next(&self) -> u64;

    /// RFC 8474 MAILBOXID — a stable identifier for this mailbox that
    /// survives RENAME (unlike the name) and is never reused for a
    /// different mailbox. `None` when the backend doesn't assign one (the
    /// OBJECTID extension is then not truthfully advertisable against it).
    fn mailbox_id(&self) -> Option<&str> {
        None
    }

    /// RFC 8474 EMAILID for `message_number` — a stable identifier for this
    /// message that survives everything a UID doesn't need to survive
    /// (RENAME of its mailbox; re-indexing). `Ok(None)` when the backend
    /// doesn't assign one.
    fn email_id(&self, message_number: u32) -> MailboxResult<Option<String>> {
        let _ = message_number;
        Ok(None)
    }

    /// Reverse of [`Self::email_id`]: the sequence number currently holding
    /// `email_id`, or `Ok(None)` if it names no message in this mailbox
    /// (never seen, expunged, or produced by a different mailbox/backend).
    /// Backends that can derive a message's identity from the id itself
    /// (see the Maildir implementation) answer this without a linear scan.
    fn sequence_for_email_id(&self, email_id: &str) -> MailboxResult<Option<u32>> {
        let _ = email_id;
        Ok(None)
    }

    /// Flags for a message.
    fn flags(&self, message_number: u32) -> MailboxResult<BTreeSet<Flag>>;

    /// Keywords for a message.
    fn keywords(&self, message_number: u32) -> MailboxResult<BTreeSet<String>> {
        let _ = message_number;
        Ok(BTreeSet::new())
    }

    /// Add or remove flags (`add == true` add, else remove).
    fn set_flags(
        &mut self,
        message_number: u32,
        flags: &BTreeSet<Flag>,
        add: bool,
    ) -> MailboxResult<()>;

    /// Replace flags entirely (system flags; `Recent` ignored if present).
    fn replace_flags(&mut self, message_number: u32, flags: &BTreeSet<Flag>) -> MailboxResult<()>;

    /// Add or remove user keywords (`add == true` add, else remove).
    fn set_keywords(
        &mut self,
        message_number: u32,
        keywords: &BTreeSet<String>,
        add: bool,
    ) -> MailboxResult<()> {
        let _ = (message_number, keywords, add);
        Err(crate::error::MailboxError::Unsupported("keywords"))
    }

    /// Replace user keywords entirely.
    fn replace_keywords(
        &mut self,
        message_number: u32,
        keywords: &BTreeSet<String>,
    ) -> MailboxResult<()> {
        let _ = (message_number, keywords);
        Err(crate::error::MailboxError::Unsupported("keywords"))
    }

    /// Session-local delete mark (POP DELE). In-memory until [`close`](Self::close)
    /// with `expunge = true`; discarded on `close(false)` or cleared by
    /// [`undelete_all`](Self::undelete_all). Does **not** rename / persist
    /// IMAP `\Deleted` — use [`set_flags`](Self::set_flags) for that.
    fn mark_deleted(&mut self, message_number: u32) -> MailboxResult<()>;

    /// Whether the message has a session delete mark (POP DELE).
    fn is_deleted(&self, message_number: u32) -> MailboxResult<bool>;

    /// Clear all session delete marks (POP RSET). Does not clear IMAP `\Deleted`.
    fn undelete_all(&mut self) -> MailboxResult<()>;

    /// Alias for [`mark_deleted`](Self::mark_deleted) (POP DELE).
    fn delete(&mut self, message_number: u32) -> MailboxResult<()> {
        self.mark_deleted(message_number)
    }

    /// Permanently remove session-deleted and `\Deleted` messages, leaving the
    /// mailbox open. Returns the sequence numbers removed (ascending, pre-renumber).
    fn expunge(&mut self) -> MailboxResult<Vec<u32>> {
        Err(crate::error::MailboxError::Unsupported("EXPUNGE"))
    }

    /// IMAP STATUS snapshot. Default derives counts / UID values from other
    /// methods; `highest_modseq` comes from [`highest_modseq`](Self::highest_modseq).
    fn status(&self) -> MailboxResult<MailboxStatus> {
        let messages = self.message_count()?;
        let mut recent = 0u32;
        let mut unseen = 0u32;
        let mut first_unseen = 0u32;
        for i in 1..=messages {
            let flags = self.flags(i)?;
            if flags.contains(&Flag::Recent) {
                recent = recent.saturating_add(1);
            }
            if !flags.contains(&Flag::Seen) {
                unseen = unseen.saturating_add(1);
                if first_unseen == 0 {
                    first_unseen = i;
                }
            }
        }
        Ok(MailboxStatus {
            messages,
            recent,
            unseen,
            first_unseen,
            uid_next: self.uid_next(),
            uid_validity: self.uid_validity(),
            highest_modseq: self.highest_modseq(),
        })
    }

    /// Highest CONDSTORE mod-sequence (0 = unsupported / unset).
    fn highest_modseq(&self) -> u64 {
        0
    }

    /// Mod-sequence for a message (0 = unsupported / unset).
    fn modseq(&self, message_number: u32) -> MailboxResult<u64> {
        let _ = message_number;
        Ok(0)
    }

    /// UIDs changed since `modseq` (exclusive). Empty when unsupported.
    fn changed_since(&self, modseq: u64) -> MailboxResult<Vec<u64>> {
        let _ = modseq;
        Ok(Vec::new())
    }

    /// UIDs expunged since `modseq` (exclusive). Empty when unsupported.
    fn expunged_since(&self, modseq: u64) -> MailboxResult<Vec<u64>> {
        let _ = modseq;
        Ok(Vec::new())
    }

    /// Begin append (streaming).
    fn start_append(
        &mut self,
        flags: &BTreeSet<Flag>,
        internal_date: Option<SystemTime>,
    ) -> MailboxResult<()>;

    /// Append chunk of RFC 822 data.
    fn append_content(&mut self, data: &[u8]) -> MailboxResult<()>;

    /// Finish append; returns new UID.
    fn end_append(&mut self) -> MailboxResult<u64>;

    /// Abort an in-progress append started via [`Self::start_append`] but
    /// not finished via [`Self::end_append`] — e.g. because a mid-stream
    /// [`Self::append_content`] call failed. Cleans up any partial state
    /// (an orphaned temp file, for backends that write incrementally) so
    /// the mailbox is left exactly as if `start_append` had never been
    /// called. Safe to call with no append in progress (a no-op) — the
    /// default implementation is exactly that, for backends with nothing
    /// to clean up.
    fn abort_append(&mut self) -> MailboxResult<()> {
        Ok(())
    }

    /// COPY to another mailbox (Maildir++). Mbox returns unsupported.
    fn copy_messages(
        &mut self,
        message_numbers: &[u32],
        destination_mailbox: &str,
    ) -> MailboxResult<BTreeMap<u32, u64>> {
        let _ = (message_numbers, destination_mailbox);
        Err(crate::error::MailboxError::Unsupported("COPY"))
    }

    /// MOVE = COPY then IMAP `\Deleted` via [`set_flags`](Self::set_flags).
    fn move_messages(
        &mut self,
        message_numbers: &[u32],
        destination_mailbox: &str,
    ) -> MailboxResult<BTreeMap<u32, u64>> {
        let map = self.copy_messages(message_numbers, destination_mailbox)?;
        let mut f = BTreeSet::new();
        f.insert(Flag::Deleted);
        for &n in message_numbers {
            self.set_flags(n, &f, true)?;
        }
        Ok(map)
    }

    /// IMAP SEARCH — **must** be invoked on the storage pool.
    fn search(&self, criteria: &SearchCriteria) -> MailboxResult<Vec<u32>>;

    /// Run `f` with the `MessageContext` for `message_number` — the same
    /// per-message metadata/header access [`Self::search`] evaluates
    /// [`SearchCriteria`] against, exposed here for RFC 5256 SORT/THREAD
    /// sort-key and threading-header extraction (issue #407). **Must** be
    /// invoked on the storage pool, same as `search`. Default: unsupported.
    fn with_message_context(
        &self,
        message_number: u32,
        f: &mut dyn FnMut(&dyn crate::search::MessageContext) -> MailboxResult<()>,
    ) -> MailboxResult<()> {
        let _ = (message_number, f);
        Err(crate::error::MailboxError::Unsupported("SORT/THREAD"))
    }
}

/// RAII wrapper around an in-progress [`Mailbox::start_append`]: stream
/// content via [`Self::append_content`], then either [`Self::commit`] to
/// finish it, or just let the guard drop — which calls
/// [`Mailbox::abort_append`] automatically unless `commit()` was already
/// reached. This is what makes a mid-stream `?` (e.g. an I/O error reading
/// the source being appended) roll back cleanly instead of leaving the
/// mailbox with an orphaned partial append.
///
/// ```ignore
/// let mut guard = AppendGuard::start(mb.as_mut(), &flags, internal_date)?;
/// for chunk in chunks {
///     guard.append_content(chunk)?; // early return here => automatic rollback
/// }
/// let uid = guard.commit()?;
/// ```
pub struct AppendGuard<'a> {
    mb: &'a mut dyn Mailbox,
    committed: bool,
}

impl<'a> AppendGuard<'a> {
    /// Calls [`Mailbox::start_append`] and returns a guard that will
    /// [`Mailbox::abort_append`] on drop unless [`Self::commit`] is reached.
    pub fn start(
        mb: &'a mut dyn Mailbox,
        flags: &BTreeSet<Flag>,
        internal_date: Option<SystemTime>,
    ) -> MailboxResult<Self> {
        mb.start_append(flags, internal_date)?;
        Ok(Self {
            mb,
            committed: false,
        })
    }

    /// Stream one chunk of content.
    pub fn append_content(&mut self, data: &[u8]) -> MailboxResult<()> {
        self.mb.append_content(data)
    }

    /// Finish the append, returning the new UID and disarming the
    /// drop-time rollback.
    pub fn commit(mut self) -> MailboxResult<u64> {
        let uid = self.mb.end_append()?;
        self.committed = true;
        Ok(uid)
    }
}

impl Drop for AppendGuard<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.mb.abort_append();
        }
    }
}

/// Multi-mailbox store for one user.
pub trait MailboxStore: Send {
    /// Open store for `username`.
    fn open(&mut self, username: &str) -> MailboxResult<()>;

    /// Close store.
    fn close(&mut self) -> MailboxResult<()>;

    /// Hierarchy delimiter.
    fn hierarchy_delimiter(&self) -> char;

    /// Personal namespace prefix.
    fn personal_namespace(&self) -> &str {
        ""
    }

    /// List mailboxes matching `pattern` (`*` / `%` wildcards).
    fn list(&self, reference: &str, pattern: &str) -> MailboxResult<Vec<MailboxInfo>>;

    /// LSUB — subscribed mailboxes matching `pattern`.
    ///
    /// Default returns [`list`](Self::list) when the backend does not track
    /// subscriptions separately.
    fn list_subscribed(&self, reference: &str, pattern: &str) -> MailboxResult<Vec<MailboxInfo>> {
        self.list(reference, pattern)
    }

    /// Create mailbox.
    fn create_mailbox(&mut self, name: &str) -> MailboxResult<()>;
    /// Delete mailbox.
    fn delete_mailbox(&mut self, name: &str) -> MailboxResult<()>;

    /// Rename mailbox.
    fn rename_mailbox(&mut self, old: &str, new: &str) -> MailboxResult<()>;

    /// Subscribe.
    fn subscribe(&mut self, name: &str) -> MailboxResult<()>;

    /// Unsubscribe.
    fn unsubscribe(&mut self, name: &str) -> MailboxResult<()>;

    /// Open a mailbox (blocking). Prefer calling from the storage pool.
    fn open_mailbox(&mut self, name: &str, read_only: bool) -> MailboxResult<Box<dyn Mailbox>>;

    /// RFC 5464 GETMETADATA: the value of one annotation `entry` (e.g.
    /// `/private/comment`) on `mailbox`, or on the server itself when
    /// `mailbox` is empty (the RFC's own convention for server
    /// annotations). `Ok(None)` when the entry has no value set — that is
    /// not an error, per RFC 5464 §3: "the server MUST NOT include entries
    /// that do not exist". Default: unsupported.
    fn get_metadata_entry(&self, mailbox: &str, entry: &str) -> MailboxResult<Option<String>> {
        let _ = (mailbox, entry);
        Err(crate::error::MailboxError::Unsupported("METADATA"))
    }

    /// RFC 5464 SETMETADATA: set (`Some`) or delete (`None`) one annotation
    /// `entry` on `mailbox` (or the server itself when `mailbox` is empty).
    /// Default: unsupported.
    fn set_metadata_entry(
        &mut self,
        mailbox: &str,
        entry: &str,
        value: Option<&str>,
    ) -> MailboxResult<()> {
        let _ = (mailbox, entry, value);
        Err(crate::error::MailboxError::Unsupported("METADATA"))
    }

    /// Entries strictly beneath `entry` that currently have a value, for
    /// GETMETADATA's `DEPTH` option — `max_depth` of `Some(1)` returns
    /// direct children only, `None` returns every descendant, and
    /// `Some(0)` (no children wanted) always returns empty without this
    /// even being called by a well-behaved caller. Order is unspecified.
    /// Default: unsupported (empty, since the base entry lookup itself
    /// already reports [`crate::error::MailboxError::Unsupported`]).
    fn list_metadata_children(
        &self,
        mailbox: &str,
        entry: &str,
        max_depth: Option<u32>,
    ) -> MailboxResult<Vec<String>> {
        let _ = (mailbox, entry, max_depth);
        Ok(Vec::new())
    }
}

/// Factory for per-session stores.
pub trait MailboxFactory: Send + Sync {
    /// Create a new store instance.
    fn create_store(&self) -> Box<dyn MailboxStore>;
}
