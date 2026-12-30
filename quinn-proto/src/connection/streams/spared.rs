//! XRAY-PATCH 66: memory for unread data, shared by the connections of a client that
//! can hold little.
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// What a connection keeps getting back of what is read, however little memory is left.
const LEAST_CREDIT: u64 = 1 << 20;

/// What connections hold unread, and how much they may.
#[derive(Debug)]
pub struct UnreadMemory {
    most: u64,
    window: AtomicU64,
    held: AtomicU64,
    awaited: AtomicU64,
    connections: AtomicU64,
}

impl UnreadMemory {
    /// Memory for `most` bytes and the first windows of two streams.
    pub const fn new(most: u64) -> Self {
        Self {
            most,
            window: AtomicU64::new(0),
            held: AtomicU64::new(0),
            awaited: AtomicU64::new(0),
            connections: AtomicU64::new(0),
        }
    }

    /// The bytes it has left.
    pub fn left(&self) -> u64 {
        (self.most + 2 * self.window.load(Relaxed)).saturating_sub(self.held.load(Relaxed))
    }
}

/// The part of one connection.
#[derive(Debug)]
pub(crate) struct Spared {
    pub(super) memory: Arc<UnreadMemory>,
    held: u64,
    awaited: u64,
}

impl Spared {
    pub(crate) fn new(memory: Arc<UnreadMemory>, window: u64) -> Self {
        memory.window.fetch_max(window, Relaxed);
        memory.connections.fetch_add(1, Relaxed);
        Self {
            memory,
            held: 0,
            awaited: 0,
        }
    }

    pub(super) fn hold(&mut self, bytes: u64) {
        self.held += bytes;
        self.memory.held.fetch_add(bytes, Relaxed);
    }

    pub(crate) fn holds(&self, bytes: u64) -> bool {
        self.held > bytes
    }

    /// Tells what may still come to streams with much unread.
    pub(super) fn awaits(&mut self, bytes: u64) {
        self.memory.awaited.fetch_add(bytes, Relaxed);
        self.memory.awaited.fetch_sub(self.awaited, Relaxed);
        self.awaited = bytes;
    }

    /// Whether some of that is to come here and would leave too little memory for others.
    pub(super) fn is_crowded(&self) -> bool {
        let for_others = self.memory.most / 4;
        self.awaited > 0 && self.memory.awaited.load(Relaxed) + for_others > self.memory.left()
    }

    /// Whether the next stream is better off in another connection: this one is crowded,
    /// or holds more than a stream and one more nobody reads would find no memory.
    pub(super) fn is_full(&self) -> bool {
        let window = self.memory.window.load(Relaxed);
        self.is_crowded() || (self.held > window && self.memory.left() < window)
    }

    /// The credit of a connection with `left` of it, once `read` bytes are no longer held.
    pub(super) fn credit(&mut self, read: u64, left: u64, window: u64) -> u64 {
        self.held -= read;
        self.memory.held.fetch_sub(read, Relaxed);
        let part = match self.is_crowded() {
            false => self.memory.left() / self.memory.connections.load(Relaxed).max(1),
            true => 0,
        };
        (left + read).min(LEAST_CREDIT).max(part.min(window))
    }
}

impl Drop for Spared {
    fn drop(&mut self) {
        self.awaits(0);
        self.memory.held.fetch_sub(self.held, Relaxed);
        self.memory.connections.fetch_sub(1, Relaxed);
    }
}
