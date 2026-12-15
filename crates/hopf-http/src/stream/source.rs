// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! Writing a response body from a source that has to block to produce it:
//! a file, a directory listing, a database cursor.
//!
//! The source is read on a storage thread, one block at a time, and a block
//! is read only once the one before it has been taken by the connection. So
//! a slow peer is read for slowly, the storage thread is never held waiting
//! for it, and at most one block is held whatever the size of the body.

use std::io::{self, Read};
use std::sync::Arc;

use hopf_core::storage::{StorageError, StorageExecutor};
use hopf_core::Bytes;

use super::{ServerResponseHandle, ServerWriter};

/// Where a response body comes from.
pub trait BodySource: Send + 'static {
    /// The next block of the body, or `None` at its end. It runs on a
    /// storage thread, so it may block.
    fn next_block(&mut self) -> io::Result<Option<Bytes>>;
}

/// A [`BodySource`] over anything readable, a block at a time. A part of a
/// file is served by seeking it first and wrapping it in [`Read::take`].
pub struct ReadSource<R> {
    reader: R,
    block: usize,
}

impl<R: Read + Send + 'static> ReadSource<R> {
    /// Read `reader` in blocks of up to `block` bytes.
    pub fn new(reader: R, block: usize) -> Self {
        Self { reader, block: block.max(1) }
    }
}

impl<R: Read + Send + 'static> BodySource for ReadSource<R> {
    fn next_block(&mut self) -> io::Result<Option<Bytes>> {
        let mut buf = vec![0u8; self.block];
        loop {
            match self.reader.read(&mut buf) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    buf.truncate(n);
                    return Ok(Some(Bytes::from(buf)));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
}

/// What runs on the connection's thread once the body has been written, or
/// the source failed: with the writer, and `Ok` if the whole body was
/// handed over. It is for the caller to end the message, or to drop the
/// connection (nothing is ended for it).
pub type SourceEnd = Box<dyn FnOnce(&mut dyn ServerWriter, io::Result<()>) + Send>;

/// Write the whole of `source` as the response body, as the peer takes it.
///
/// Call it from a writer callback once the headers have been given. If the
/// connection goes away first the transfer is dropped, `on_end` is not
/// called, and the source is dropped with it.
pub fn write_from(
    storage: &Arc<StorageExecutor>,
    writer: &mut dyn ServerWriter,
    source: impl BodySource,
    on_end: impl FnOnce(&mut dyn ServerWriter, io::Result<()>) + Send + 'static,
) {
    Pump {
        storage: Arc::clone(storage),
        rh: writer.response_handle(),
        source: Box::new(source),
        on_end: Box::new(on_end),
    }
    .read_next();
}

struct Pump {
    storage: Arc<StorageExecutor>,
    rh: ServerResponseHandle,
    source: Box<dyn BodySource>,
    on_end: SourceEnd,
}

impl Pump {
    /// Read the next block on a storage thread.
    fn read_next(self) {
        let Pump { storage, rh, mut source, on_end } = self;
        let conn = rh.conn_handle().clone();
        let again = Arc::clone(&storage);
        let back = rh.clone();
        storage.submit_on(
            conn,
            move || {
                let block = source.next_block();
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>((source, block))
            },
            move |result| {
                let rh = back.clone();
                back.execute(move |w| match result {
                    Ok((source, Ok(Some(block)))) => {
                        Pump { storage: again, rh, source, on_end }.deliver(w, block)
                    }
                    Ok((_, Ok(None))) => on_end(w, Ok(())),
                    Ok((_, Err(e))) => on_end(w, Err(e)),
                    Err(StorageError::Rejected) => {
                        on_end(w, Err(io::Error::other("storage queue full")))
                    }
                    Err(e) => on_end(w, Err(io::Error::other(e.to_string()))),
                });
            },
        );
    }

    /// Give the writer a block, and read the next once it has all been
    /// taken.
    fn deliver(self, writer: &mut dyn ServerWriter, mut block: Bytes) {
        writer.body_content(&mut block);
        if block.is_empty() {
            self.read_next();
        } else {
            writer.on_writable(Box::new(move |writer| self.deliver(writer, block)));
        }
    }
}
