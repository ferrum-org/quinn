//! XRAY-PATCH 66: memory for unread data, shared by the connections of a client that
//! can hold little.
use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::Waker,
};

use slab::Slab;

use crate::{Duration, Instant};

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
    /// What others than its connections hold.
    beside: u64,
    /// The stream each connection would stop first.
    heaviest: Slab<Option<Unread>>,
    /// The drivers of connections that are over, to be woken once more than this is held.
    over: Slab<Option<(u64, Waker)>>,
}

impl Shared {
    /// What is held by its connections and beside them.
    fn all(&self) -> u64 {
        self.held + self.beside
    }

    /// Wakes those of `over` that are due.
    fn wake_over(&mut self) {
        let all = self.all();
        for (_, over) in &mut self.over {
            if let Some((_, driver)) = over.take_if(|(until, _)| all > *until) {
                driver.wake();
            }
        }
    }
}

impl UnreadMemory {
    /// Memory for `most` bytes.
    pub const fn new(most: u64) -> Self {
        let shared = Shared {
            held: 0,
            beside: 0,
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
        self.most.saturating_sub(self.lock().all())
    }

    /// Others than its connections hold `bytes` of it. Returns how much they may before
    /// streams nobody reads are stopped.
    pub fn hold_beside(&self, bytes: u64) -> u64 {
        let mut shared = self.lock();
        let has_grown = bytes > shared.beside;
        shared.beside = bytes;
        if has_grown {
            shared.wake_over();
        }
        self.most.saturating_sub(SPARE + shared.held)
    }

    fn lock(&self) -> MutexGuard<'_, Shared> {
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a stream holds, and since when none of it was read.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unread {
    pub(super) held: u64,
    pub(super) since: Instant,
}

impl Unread {
    pub(super) fn is_left_for(&self, after: Duration, now: Instant) -> bool {
        self.since + after <= now
    }

    pub(super) fn weight(&self, now: Instant) -> u128 {
        let unread_for = now.saturating_duration_since(self.since).as_millis();
        u128::from(self.held) * (1 + unread_for)
    }
}

/// The part of one connection.
#[derive(Debug)]
pub(crate) struct Spared {
    memory: Arc<UnreadMemory>,
    held: u64,
    place: usize,
    /// Its driver's place once it is over.
    over: Option<usize>,
}

impl Spared {
    pub(crate) fn new(memory: Arc<UnreadMemory>) -> Self {
        let place = memory.lock().heaviest.insert(None);
        Self {
            memory,
            held: 0,
            place,
            over: None,
        }
    }

    pub(super) fn hold(&mut self, bytes: u64) {
        self.held += bytes;
        let mut shared = self.memory.lock();
        shared.held += bytes;
        shared.wake_over();
    }

    pub(crate) fn holds_any(&self) -> bool {
        self.held > 0
    }

    pub(super) fn is_short(&self) -> bool {
        self.memory.left() < SPARE
    }

    /// Tells the others its `heaviest` stream not read for `after`; returns whether theirs
    /// weigh less.
    pub(super) fn is_heaviest(
        &self,
        heaviest: Option<Unread>,
        after: Duration,
        now: Instant,
    ) -> bool {
        let mut shared = self.memory.lock();
        shared.heaviest[self.place] = heaviest;
        let weight = |unread: Option<Unread>| {
            let left = unread.filter(|unread| unread.is_left_for(after, now));
            left.map_or(0, |unread| unread.weight(now))
        };
        let own = weight(heaviest);
        (shared.heaviest.iter()).all(|(_, &other)| weight(other) <= own)
    }

    /// The credit of a connection with `left` of it, once `read` bytes are no longer held.
    pub(super) fn credit(&mut self, read: u64, left: u64, window: u64) -> u64 {
        self.held -= read;
        let mut shared = self.memory.lock();
        shared.held -= read;
        let connections = (shared.heaviest.len() - shared.over.len()).max(1) as u64;
        let part = self.memory.most.saturating_sub(shared.all()) / connections;
        (left + read).min(SPARE).max(part.min(window))
    }

    /// Whether the connection is over and holds nothing any more.
    pub(super) fn is_done(&self) -> bool {
        self.held == 0 && self.over.is_some()
    }

    /// The connection is over, its `heaviest` stream being this; returns whether all hold
    /// more than there is memory for. `driver` is woken once there is little left, and once
    /// there is none.
    pub(super) fn leave(&mut self, heaviest: Option<Unread>, driver: Option<&Waker>) -> bool {
        let most = self.memory.most;
        let mut shared = self.memory.lock();
        shared.heaviest[self.place] = heaviest;
        let over = *(self.over).get_or_insert_with(|| shared.over.insert(None));
        if let Some(driver) = driver {
            let enough = most.saturating_sub(SPARE);
            let until = if shared.all() > enough { most } else { enough };
            shared.over[over] = Some((until, driver.clone()));
        }
        shared.all() > most
    }
}

impl Drop for Spared {
    fn drop(&mut self) {
        let mut shared = self.memory.lock();
        shared.held -= self.held;
        shared.heaviest.remove(self.place);
        if let Some(over) = self.over {
            shared.over.remove(over);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
    use std::task::Wake;

    use super::*;

    #[test]
    fn a_connection_that_is_over_takes_no_part_of_the_credit() {
        let memory = Arc::new(UnreadMemory::new(8 * SPARE));
        let [mut goes_on, mut over] = [(); 2].map(|()| Spared::new(memory.clone()));
        assert_eq!(goes_on.credit(0, 0, u64::MAX), 4 * SPARE);
        assert!(!over.leave(None, None));
        assert_eq!(goes_on.credit(0, 0, u64::MAX), 8 * SPARE);
        drop(over);
        let _next = Spared::new(memory.clone());
        assert_eq!(goes_on.credit(0, 0, u64::MAX), 4 * SPARE);
    }

    #[test]
    fn what_others_hold_leaves_less_credit_and_wakes_a_connection_that_is_over() {
        struct Woken(AtomicBool);
        impl Wake for Woken {
            fn wake(self: Arc<Self>) {
                self.0.store(true, Relaxed);
            }
        }
        let memory = Arc::new(UnreadMemory::new(8 * SPARE));
        let [mut goes_on, mut over] = [(); 2].map(|()| Spared::new(memory.clone()));
        let woken = Arc::new(Woken(AtomicBool::new(false)));
        over.hold(2 * SPARE);
        assert!(!over.leave(None, Some(&woken.clone().into())));
        assert_eq!(memory.hold_beside(4 * SPARE), 5 * SPARE);
        assert_eq!(goes_on.credit(0, 0, u64::MAX), 2 * SPARE);
        assert!(!goes_on.is_short() && !woken.0.load(Relaxed));
        memory.hold_beside(6 * SPARE);
        assert!(goes_on.is_short() && woken.0.load(Relaxed));
        memory.hold_beside(0);
        assert_eq!(goes_on.credit(0, 0, u64::MAX), 6 * SPARE);
    }
}
