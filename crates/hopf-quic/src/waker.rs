// Copyright (C) 2026 Chris Burdess <dog@gnu.org>

//! How the QUIC driver is told there is something to do.
//!
//! Another thread has to signal the poll the driver may be waiting in. The
//! driver's own thread, where stream handlers run, is not waiting in it: it
//! only has to go round its loop once more before it next does.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::thread::{self, ThreadId};

/// The signal that ends a driver's wait, shared with everything that queues
/// work for it.
pub(crate) struct DriverWaker {
    waker: mio::Waker,
    /// The driver's thread, once it is running.
    driver: OnceLock<ThreadId>,
    /// The driver queued work for itself since it last looked.
    again: AtomicBool,
    /// Signals sent from the driver's own thread.
    #[cfg(all(test, feature = "integration"))]
    own_signals: std::sync::atomic::AtomicUsize,
}

impl DriverWaker {
    pub(crate) fn new(registry: &mio::Registry, token: mio::Token) -> io::Result<Self> {
        Ok(Self {
            waker: mio::Waker::new(registry, token)?,
            driver: OnceLock::new(),
            again: AtomicBool::new(false),
            #[cfg(all(test, feature = "integration"))]
            own_signals: Default::default(),
        })
    }

    /// Called by the driver on its own thread, before it does anything.
    pub(crate) fn drive_from_current_thread(&self) {
        let _ = self.driver.set(thread::current().id());
    }

    /// See to it that the driver looks at what has been queued.
    pub(crate) fn wake(&self) -> io::Result<()> {
        if self.driver.get() == Some(&thread::current().id()) {
            // Only this thread reads or writes it from here on.
            self.again.store(true, Ordering::Relaxed);
            return Ok(());
        }
        self.signal()
    }

    fn signal(&self) -> io::Result<()> {
        #[cfg(all(test, feature = "integration"))]
        if self.driver.get() == Some(&thread::current().id()) {
            self.own_signals.fetch_add(1, Ordering::Relaxed);
        }
        self.waker.wake()
    }

    /// Whether the driver must go round again instead of waiting; asked by
    /// the driver, which this answers only once for each time.
    pub(crate) fn take_again(&self) -> bool {
        self.again.swap(false, Ordering::Relaxed)
    }

    #[cfg(all(test, feature = "integration"))]
    pub(crate) fn own_signals(&self) -> usize {
        self.own_signals.load(Ordering::Relaxed)
    }
}
