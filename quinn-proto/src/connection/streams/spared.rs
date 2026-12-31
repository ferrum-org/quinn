//! XRAY-PATCH 66: memory for unread data, shared by the connections of a client that
//! can hold little.
use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::Waker,
};

use slab::Slab;

/// With less left, streams nobody reads are stopped; up to so much credit a connection
/// gets back what is read, however little is left.
const SPARE: u64 = 4 << 20;

/// What connections hold unread, and how much they may.
#[derive(Debug)]
pub struct UnreadMemory {
    most: u64,
    shared: Mutex<Shared>,
}

#[derive(Debug)]
struct Shared {
    held: u64,
    /// The weight of the stream each connection would stop first.
    heaviest: Slab<u128>,
    /// The drivers of connections that are over, to be woken once there is no memory.
    over: Slab<Option<Waker>>,
}

impl UnreadMemory {
    /// Memory for `most` bytes.
    pub const fn new(most: u64) -> Self {
        let shared = Shared {
            held: 0,
            heaviest: Slab::new(),
            over: Slab::new(),
        };
        Self {
            most,
            shared: Mutex::new(shared),
        }
    }

    /// The bytes it has left.
    pub fn left(&self) -> u64 {
        self.most.saturating_sub(self.lock().held)
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The part of one connection.
#[derive(Debug)]
pub(crate) struct Spared {
    memory: Arc<UnreadMemory>,
    held: u64,
    /// None once the connection is over.
    place: Option<usize>,
    /// Its driver's place once it is over.
    driver: Option<usize>,
}

impl Spared {
    pub(crate) fn new(memory: Arc<UnreadMemory>) -> Self {
        let place = Some(memory.lock().heaviest.insert(0));
        Self {
            memory,
            held: 0,
            place,
            driver: None,
        }
    }

    pub(super) fn hold(&mut self, bytes: u64) {
        self.held += bytes;
        let mut shared = self.memory.lock();
        shared.held += bytes;
        if shared.held > self.memory.most {
            for (_, driver) in &mut shared.over {
                driver.take().into_iter().for_each(Waker::wake);
            }
        }
    }

    pub(crate) fn holds_any(&self) -> bool {
        self.held > 0
    }

    pub(super) fn is_short(&self) -> bool {
        self.memory.left() < SPARE
    }

    /// Tells the others the `weight` of its stream; returns whether theirs weigh less.
    pub(super) fn is_heaviest(&self, weight: u128) -> bool {
        let mut shared = self.memory.lock();
        if let Some(place) = self.place {
            shared.heaviest[place] = weight;
        }
        shared.heaviest.iter().all(|(_, &other)| other <= weight)
    }

    /// The credit of a connection with `left` of it, once `read` bytes are no longer held.
    pub(super) fn credit(&mut self, read: u64, left: u64, window: u64) -> u64 {
        self.held -= read;
        let mut shared = self.memory.lock();
        shared.held -= read;
        let connections = shared.heaviest.len().max(1) as u64;
        let part = self.memory.most.saturating_sub(shared.held) / connections;
        (left + read).min(SPARE).max(part.min(window))
    }

    /// Whether the connection is over and holds nothing any more.
    pub(super) fn is_done(&self) -> bool {
        self.held == 0 && self.place.is_none()
    }

    /// The connection is over and holds `held` bytes more; returns whether that is more
    /// than there is memory for. If not, `driver` is woken once it is.
    pub(super) fn leave(&mut self, held: u64, driver: Option<&Waker>) -> bool {
        let mut shared = self.memory.lock();
        shared.held -= self.held - held;
        self.held = held;
        if let Some(place) = self.place.take() {
            shared.heaviest.remove(place);
        }
        let is_full = shared.held > self.memory.most;
        if let Some(driver) = driver.filter(|_| !is_full) {
            let at = *(self.driver).get_or_insert_with(|| shared.over.insert(None));
            shared.over[at] = Some(driver.clone());
        }
        is_full
    }
}

impl Drop for Spared {
    fn drop(&mut self) {
        self.leave(0, None);
        if let Some(at) = self.driver {
            self.memory.lock().over.remove(at);
        }
    }
}
