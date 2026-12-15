// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! IMAP-level mailbox storage (mbox + Maildir++).
//!
//! Indexing and searching must run on the Runtime storage pool — see [`pool`].

#![warn(missing_docs)]

mod config;
mod error;
mod flag;
mod list;
mod memory;
mod message_set;
mod name_codec;
mod search;
mod traits;

pub mod index;
pub mod maildir;
pub mod mbox;
pub mod pool;

pub use config::IndexConfig;
pub use error::{MailboxError, MailboxResult};
pub use flag::Flag;
pub use maildir::{MaildirFactory, MaildirMailbox, MaildirStore};
pub use memory::{MemoryFactory, MemoryMailbox, MemoryStore};
pub use mbox::{MboxFactory, MboxFlagsFile, MboxMailbox, MboxStore};
pub use message_set::{MessageRange, MessageSet, WILDCARD};
pub use name_codec::MailboxNameCodec;
pub use search::{
    body_contains_streaming, MessageContext, SearchCriteria, StreamingSubstringMatcher,
};
pub use traits::{
    AppendGuard, Mailbox, MailboxAttribute, MailboxFactory, MailboxInfo, MailboxStatus,
    MailboxStore, MessageDescriptor, MessageReadCallback, MessageStream,
};
