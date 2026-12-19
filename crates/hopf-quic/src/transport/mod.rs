// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! In-tree RFC 9000 QUIC transport (Gumdrop-shaped; Phase 3).

#![allow(dead_code)]

pub mod cid;
pub mod connection;
pub(crate) mod ecn;
pub mod endpoint;
pub mod frame;
pub(crate) mod key_update;
pub(crate) mod mtu;
pub mod packet;
pub(crate) mod path;
pub mod quic_lb;
pub mod recovery;
pub mod stream;
pub mod tls_bridge;
pub(crate) mod token;
pub mod types;
pub mod varint;
pub mod version;

