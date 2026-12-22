use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use bytes::Bytes;
use thiserror::Error;
use tracing::{debug, trace};

use super::{Connection, Event};
use crate::{
    TransportError,
    frame::{Datagram, FrameStruct},
};

thread_local! {
    /// XRAY-PATCH 51: [`with_datagram_priority`] is running on this thread.
    static PRIORITY: Cell<bool> = const { Cell::new(false) };
    /// XRAY-PATCH 54: [`with_datagram_room`]'s gauge on this thread.
    static ROOM: RefCell<Option<Arc<AtomicUsize>>> = const { RefCell::new(None) };
}

/// XRAY-PATCH 54: from the first [`Datagrams::send_buffer_space`] called while `f` runs on this
/// thread, `room` follows what that says, for as long as the connection lives or until another
/// takes its place: a connection keeps one. An application
/// that wants to know it before each datagram reads it there without the connection's lock: held
/// by the driver as it builds packets, that lock kept the datagrams of one burst apart, and they
/// left in several short trains rather than one.
pub fn with_datagram_room<R>(room: &Arc<AtomicUsize>, f: impl FnOnce() -> R) -> R {
    struct Reset(Option<Arc<AtomicUsize>>);
    impl Drop for Reset {
        fn drop(&mut self) {
            ROOM.with(|r| *r.borrow_mut() = self.0.take());
        }
    }
    let _reset = Reset(ROOM.with(|r| r.borrow_mut().replace(room.clone())));
    f()
}

/// XRAY-PATCH 51: a datagram queued by [`Datagrams::send`] while `f` runs
/// on this thread goes ahead of the ordinary datagrams already queued (and
/// behind the earlier priority ones): a call's packet waits behind no bulk
/// flow's. The priority datagrams hold at most an eighth of the send
/// buffer and 16 KiB: past that the oldest of them is dropped, whatever
/// `drop` says, and a datagram larger than that is an ordinary one. While both kinds wait, a quarter of the bytes is the ordinary ones'. A
/// full queue drops its oldest ordinary datagram first. Nothing changes on
/// the wire but the order in which queued datagrams go.
///
/// quinn's `Connection::send_datagram` calls [`Datagrams::send`] on the
/// caller's thread, so wrapping that call is enough.
pub fn with_datagram_priority<R>(f: impl FnOnce() -> R) -> R {
    struct Reset(bool);
    impl Drop for Reset {
        fn drop(&mut self) {
            PRIORITY.with(|p| p.set(self.0));
        }
    }
    let _reset = Reset(PRIORITY.with(|p| p.replace(true)));
    f()
}

/// XRAY-PATCH 51: the priority lane's bytes, however large the queue: what waits in it is a
/// call's delay.
const MAX_LANE: usize = 16 * 1024;

/// XRAY-PATCH 53: the bytes of a DATAGRAM frame beside its data, up to 16383 of them.
const DATAGRAM_OVERHEAD: usize = 1 + 2;

/// API to control datagram traffic
pub struct Datagrams<'a> {
    pub(super) conn: &'a mut Connection,
}

impl Datagrams<'_> {
    /// Queue an unreliable, unordered datagram for immediate transmission
    ///
    /// If `drop` is true, previously queued datagrams which are still unsent may be discarded to
    /// make space for this datagram, in order of oldest to newest. If `drop` is false, and there
    /// isn't enough space due to previously queued datagrams, this function will return
    /// `SendDatagramError::Blocked`. `Event::DatagramsUnblocked` will be emitted once datagrams
    /// have been sent.
    ///
    /// Returns `Err` iff a `len`-byte datagram cannot currently be sent.
    pub fn send(&mut self, data: Bytes, drop: bool) -> Result<(), SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        let send_buffer_size = self.conn.config.datagram_send_buffer_size;
        let Some(max_buffer_payload) = send_buffer_size.checked_sub(size_of::<Datagram>()) else {
            return Err(SendDatagramError::TooLarge);
        };
        if data.len() > Ord::min(max, max_buffer_payload) {
            return Err(SendDatagramError::TooLarge);
        }
        if drop {
            // XRAY-PATCH 51: the oldest ordinary datagram goes first.
            self.conn
                .datagrams
                .make_space_for(data.len(), send_buffer_size);
        } else if !self
            .conn
            .datagrams
            .has_send_buffer_space(data.len(), send_buffer_size)
        {
            self.conn.datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(data));
        }
        let datagram = Datagram { data };
        // XRAY-PATCH 51: ahead of the ordinary ones. A full lane drops its
        // own oldest: among the ordinary ones they would take those's share.
        let outgoing = &mut self.conn.datagrams.outgoing;
        let lane = Ord::min(send_buffer_size / 8, MAX_LANE);
        if PRIORITY.with(Cell::get) && datagram.data.len() <= lane {
            while outgoing.priority_bytes + datagram.data.len() > lane
                && outgoing.drop_oldest_priority()
            {}
            outgoing.push_priority(datagram);
        } else {
            outgoing.push_back(datagram);
        }
        self.conn.datagrams.tell_room();
        Ok(())
    }

    /// Discard queued datagrams that no longer fit the active path, waking blocked senders.
    pub(super) fn drop_oversized(&mut self) {
        let Some(max_datagram_size) = self.max_size() else {
            return;
        };
        if !self.conn.datagrams.drop_oversized(max_datagram_size)
            || !self.conn.datagrams.send_blocked
        {
            return;
        }

        self.conn.datagrams.send_blocked = false;
        self.conn.events.push_back(Event::DatagramsUnblocked);
    }

    /// Compute the maximum size of datagrams that may passed to `send_datagram`
    ///
    /// Returns `None` if datagrams are unsupported by the peer or disabled locally.
    ///
    /// This may change over the lifetime of a connection according to variation in the path MTU
    /// estimate. The peer can also enforce an arbitrarily small fixed limit, but if the peer's
    /// limit is large this is guaranteed to be a little over a kilobyte at minimum.
    ///
    /// Not necessarily the maximum size of received datagrams.
    pub fn max_size(&self) -> Option<usize> {
        // We use the conservative overhead bound for any packet number, reducing the budget by at
        // most 3 bytes, so that PN size fluctuations don't cause users sending maximum-size
        // datagrams to suffer avoidable packet loss.
        // XRAY-PATCH 53: the frame's own overhead, not its bound: a type and a length of two
        // bytes for any size a packet holds. A message of 1200 bytes and its header fit a packet
        // of 1252 (Firefox's), where the bound's six bytes more made two of it.
        let max_size = self.conn.path.current_mtu() as usize
            - self.conn.predict_1rtt_overhead(None)
            - DATAGRAM_OVERHEAD;
        let limit = match self.conn.peer_params.max_datagram_frame_size {
            Some(size) => size.into_inner(),
            None => self.conn.config.assume_peer_max_datagram_frame_size?,
        }
        .saturating_sub(Datagram::SIZE_BOUND as u64);
        Some(limit.min(max_size as u64) as usize)
    }

    /// Receive an unreliable, unordered datagram
    pub fn recv(&mut self) -> Option<Bytes> {
        self.conn.datagrams.recv()
    }

    /// Bytes available in the outgoing datagram buffer
    ///
    /// When greater than zero, [`send`](Self::send)ing a datagram of at most this size is
    /// guaranteed not to cause older datagrams to be dropped.
    pub fn send_buffer_space(&mut self) -> usize {
        let buffer = self.conn.config.datagram_send_buffer_size;
        // XRAY-PATCH 54
        if let Some(room) = ROOM.with(|r| r.borrow_mut().take()) {
            self.conn.datagrams.room = Some((room, buffer));
            self.conn.datagrams.tell_room();
        }
        self.conn.datagrams.outgoing.room(buffer)
    }
}

#[derive(Default)]
pub(super) struct DatagramState {
    pub(super) incoming: DatagramBuffer,
    pub(super) outgoing: DatagramBuffer,
    pub(super) send_blocked: bool,
    /// XRAY-PATCH 54: [`with_datagram_room`]'s gauge, and the buffer's size.
    room: Option<(Arc<AtomicUsize>, usize)>,
}

impl DatagramState {
    pub(super) fn received(
        &mut self,
        datagram: Datagram,
        window: &Option<usize>,
    ) -> Result<bool, TransportError> {
        let window = match window {
            None => {
                return Err(TransportError::PROTOCOL_VIOLATION(
                    "unexpected DATAGRAM frame",
                ));
            }
            Some(x) => *x,
        };

        let size_with_overhead = datagram.data.len() + size_of::<Datagram>();

        if size_with_overhead > window {
            return Err(TransportError::PROTOCOL_VIOLATION("oversized datagram"));
        }

        let was_empty = self.incoming.is_empty();
        while self.incoming.memory_used() + size_with_overhead > window {
            debug!("dropping stale datagram");
            self.recv();
        }

        // XRAY-PATCH 21: own the payload; the frame's `Bytes` shares the
        // whole receive batch, which the `size_with_overhead` budget does not see.
        self.incoming.push_back(Datagram {
            data: Bytes::copy_from_slice(&datagram.data),
        });
        Ok(was_empty)
    }

    /// XRAY-PATCH 54: after every change of the outgoing queue.
    fn tell_room(&self) {
        if let Some((room, buffer)) = &self.room {
            room.store(self.outgoing.room(*buffer), Ordering::Relaxed);
        }
    }

    fn make_space_for(&mut self, datagram_len: usize, send_buffer_size: usize) {
        while !self.has_send_buffer_space(datagram_len, send_buffer_size) {
            // XRAY-PATCH 51: the oldest ordinary datagram, then priority ones.
            let Some(prev) = self.outgoing.pop_oldest_ordinary() else {
                break;
            };
            trace!(len = prev.data.len(), "dropping outgoing datagram");
        }
    }

    fn has_send_buffer_space(&self, datagram_len: usize, send_buffer_size: usize) -> bool {
        let Some(total) = self
            .outgoing
            .memory_used()
            .checked_add(datagram_len)
            .and_then(|total| total.checked_add(size_of::<Datagram>()))
        else {
            return false;
        };

        total <= send_buffer_size
    }

    /// Discard outgoing datagrams with a payload larger than `max_payload` bytes
    ///
    /// Returns whether any datagrams were dropped.
    ///
    /// Used to ensure that reductions in MTU don't get us stuck in a state where we have a datagram
    /// queued but can't send it.
    pub(super) fn drop_oversized(&mut self, max_payload: usize) -> bool {
        let mut dropped_any = false;
        // XRAY-PATCH 51: the priority lane is recounted as it is kept.
        let (mut index, lane) = (0, self.outgoing.priority);
        let (mut priority, mut priority_bytes) = (0, 0);
        let mut let_in = self.outgoing.let_in;
        self.outgoing.queue.retain(|datagram| {
            let in_lane = index < lane;
            index += 1;
            let result = datagram.data.len() <= max_payload;
            if !result {
                trace!(
                    "dropping {} byte datagram violating {} byte limit",
                    datagram.data.len(),
                    max_payload
                );
                self.outgoing.payload_bytes -= datagram.data.len();
                dropped_any = true;
                let_in &= index != 1;
            } else if in_lane {
                priority += 1;
                priority_bytes += datagram.data.len();
            }
            result
        });
        self.outgoing.priority = priority;
        self.outgoing.priority_bytes = priority_bytes;
        self.outgoing.let_in = let_in;
        self.tell_room();
        dropped_any
    }

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write(&mut self, buf: &mut Vec<u8>, max_size: usize) -> bool {
        // XRAY-PATCH 51: looked at before it is taken, so a datagram that
        // does not fit stays where it is, in its lane.
        match self.outgoing.queue.front() {
            Some(x) if buf.len() + x.size(true) <= max_size => {}
            // Future work: we could be more clever about cramming small datagrams into
            // mostly-full packets when a larger one is queued first
            _ => return false,
        }
        let Some(datagram) = self.outgoing.pop_front() else {
            return false;
        };

        trace!(len = datagram.data.len(), "DATAGRAM");
        datagram.encode(true, buf);
        self.tell_room();
        true
    }

    pub(super) fn recv(&mut self) -> Option<Bytes> {
        let x = self.incoming.pop_front()?.data;
        Some(x)
    }
}

#[derive(Default)]
pub(super) struct DatagramBuffer {
    queue: VecDeque<Datagram>,
    payload_bytes: usize,
    /// XRAY-PATCH 51: the first `priority` datagrams of `queue` are the
    /// priority lane ([`with_datagram_priority`]), `priority_bytes` their
    /// payload.
    priority: usize,
    priority_bytes: usize,
    /// Bytes the lane sent while ordinary datagrams waited, less
    /// [`LANE_SHARE`] times those let in.
    lane_run: isize,
    /// The lane's head is an ordinary datagram let in.
    let_in: bool,
}

/// XRAY-PATCH 51: while both wait, one byte in this many is an ordinary
/// datagram's: a lane that is never empty must not stop the rest.
const LANE_SHARE: usize = 4;

impl DatagramBuffer {
    fn push_back(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.queue.push_back(datagram);
    }

    /// XRAY-PATCH 51: behind the priority lane, ahead of the rest.
    fn push_priority(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.priority_bytes += datagram.data.len();
        self.queue.insert(self.priority, datagram);
        self.priority += 1;
    }

    fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = self.queue.pop_front()?;
        self.payload_bytes -= datagram.data.len();
        if self.priority > 0 {
            self.priority -= 1;
            self.priority_bytes -= datagram.data.len();
            self.lane_run += datagram.data.len() as isize;
            self.let_in = false;
        }
        self.let_ordinary_in();
        Some(datagram)
    }

    /// XRAY-PATCH 51: the oldest ordinary datagram takes the lane's head as
    /// soon as the lane sent something while it waited, and the lane then
    /// sends [`LANE_SHARE`] times its size (itself counted) before the next.
    fn let_ordinary_in(&mut self) {
        let waiting = match self.priority {
            0 => None,
            lane => self.queue.get(lane).map(|d| d.data.len()),
        };
        let Some(len) = waiting else {
            self.lane_run = 0;
            return;
        };
        if self.lane_run > 0 && !self.let_in {
            if let Some(datagram) = self.queue.remove(self.priority) {
                self.queue.push_front(datagram);
                self.priority += 1;
                self.priority_bytes += len;
                self.let_in = true;
                self.lane_run -= (LANE_SHARE * len) as isize;
            }
        }
    }

    /// XRAY-PATCH 51: drops the lane's oldest datagram, not an ordinary one
    /// let in. Returns whether there was one.
    fn drop_oldest_priority(&mut self) -> bool {
        let index = usize::from(self.let_in);
        if index >= self.priority {
            return false;
        }
        let Some(datagram) = self.queue.remove(index) else {
            return false;
        };
        self.payload_bytes -= datagram.data.len();
        self.priority -= 1;
        self.priority_bytes -= datagram.data.len();
        true
    }

    /// XRAY-PATCH 51: the oldest datagram outside the priority lane, else
    /// the lane's oldest.
    fn pop_oldest_ordinary(&mut self) -> Option<Datagram> {
        if self.queue.len() <= self.priority {
            return self.pop_front();
        }
        let datagram = self.queue.remove(self.priority)?;
        self.payload_bytes -= datagram.data.len();
        Some(datagram)
    }

    fn memory_used(&self) -> usize {
        self.payload_bytes
            .saturating_add(self.queue.len() * size_of::<Datagram>())
    }

    /// What a buffer of `size` bytes still takes in one datagram
    fn room(&self, size: usize) -> usize {
        size.saturating_sub(self.memory_used())
            .saturating_sub(size_of::<Datagram>())
    }

    pub(super) fn can_send_1rtt(&self, max_size: usize) -> bool {
        self.queue.front().is_some_and(|x| x.size(true) <= max_size)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XRAY-PATCH 21: a queued datagram no longer keeps its packet's
    /// buffer alive.
    #[test]
    fn received_datagrams_own_their_payload() {
        let packet = Bytes::from(vec![7u8; 1452]);
        let mut state = DatagramState::default();
        state
            .received(
                Datagram {
                    data: packet.slice(10..11),
                },
                &Some(1 << 20),
            )
            .unwrap();
        let queued = state.incoming.queue[0].data.clone();
        assert_eq!(&queued[..], &[7]);
        assert!(!packet.as_ptr_range().contains(&queued.as_ptr()));
        drop(packet);
        assert_eq!(state.recv().unwrap(), Bytes::from_static(&[7]));
    }

    /// XRAY-PATCH 54: the gauge says after every change what the queue takes.
    #[test]
    fn the_room_told_is_the_queue_s() {
        const BUFFER: usize = 10_000;
        let room = Arc::new(AtomicUsize::new(0));
        let mut state = DatagramState {
            room: Some((room.clone(), BUFFER)),
            ..Default::default()
        };
        let told = |state: &DatagramState| {
            assert_eq!(room.load(Ordering::Relaxed), state.outgoing.room(BUFFER));
            room.load(Ordering::Relaxed)
        };
        for len in [10, 1200, 900, 1100] {
            state.outgoing.push_back(datagram(len));
        }
        state.tell_room();
        let full = told(&state);
        assert!(state.write(&mut Vec::new(), 1200));
        let less = told(&state);
        assert!(less > full);
        assert!(state.drop_oversized(1000));
        assert!(told(&state) > less);
        assert!(state.write(&mut Vec::new(), 1200));
        assert_eq!(told(&state), BUFFER - size_of::<Datagram>());
    }

    fn datagram(len: usize) -> Datagram {
        Datagram {
            data: Bytes::from(vec![0; len]),
        }
    }

    fn lens(state: &DatagramState) -> Vec<usize> {
        state.outgoing.queue.iter().map(|d| d.data.len()).collect()
    }

    /// XRAY-PATCH 51: priority datagrams go ahead of ordinary ones, in
    /// their own order; the lane empties as they are taken.
    #[test]
    fn priority_datagrams_go_first_in_order() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(datagram(10));
        state.outgoing.push_back(datagram(11));
        state.outgoing.push_priority(datagram(1));
        state.outgoing.push_priority(datagram(2));
        state.outgoing.push_back(datagram(12));
        assert_eq!(lens(&state), [1, 2, 10, 11, 12]);
        assert_eq!(state.outgoing.priority, 2);
        assert_eq!(state.outgoing.priority_bytes, 3);
        assert_eq!(state.outgoing.pop_front().unwrap().data.len(), 1);
        // The oldest ordinary one goes next, then the lane again.
        assert_eq!(state.outgoing.priority, 2);
        state.outgoing.push_priority(datagram(3));
        assert_eq!(lens(&state), [10, 2, 3, 11, 12]);
        assert_eq!(state.outgoing.payload_bytes, 38);
    }

    /// XRAY-PATCH 51: a lane that is never empty leaves the rest a quarter
    /// of the bytes, also when both the lane and the queue overflow; one that
    /// is often empty is not held up.
    #[test]
    fn a_full_lane_does_not_stop_the_rest() {
        const BUFFER: usize = 128 * 1024;
        let mut state = DatagramState::default();
        let (mut small, mut big) = (0, 0);
        let mut credit = 0;
        for tick in 0..100_000 {
            // 6 parts of small ones and 5 of large ones for 5 of the path.
            if tick % 2 == 0 {
                let lane = BUFFER / 8;
                while state.outgoing.priority_bytes + 400 > lane
                    && state.outgoing.drop_oldest_priority()
                {}
                state.make_space_for(400, BUFFER);
                state.outgoing.push_priority(datagram(400));
            }
            if tick % 7 == 0 {
                state.make_space_for(1200, BUFFER);
                state.outgoing.push_back(datagram(1200));
            }
            credit += 170;
            while let Some(len) = state.outgoing.queue.front().map(|d| d.data.len()) {
                if len > credit {
                    break;
                }
                credit -= len;
                match state.outgoing.pop_front().unwrap().data.len() {
                    400 => small += 400,
                    len => big += len,
                }
            }
            let lane = state.outgoing.queue.iter().take(state.outgoing.priority);
            assert_eq!(
                lane.map(|d| d.data.len()).sum::<usize>(),
                state.outgoing.priority_bytes
            );
        }
        let share = big as f64 / (small + big) as f64;
        assert!((0.22..0.28).contains(&share), "{share}");
        // A call's packet now and then always finds the head free.
        while state.outgoing.priority > 0 {
            state.outgoing.pop_front();
        }
        for _ in 0..20 {
            state.outgoing.push_priority(datagram(300));
            assert_eq!(state.outgoing.pop_front().unwrap().data.len(), 300);
            assert_eq!(state.outgoing.pop_front().unwrap().data.len(), 1200);
        }
    }

    /// XRAY-PATCH 51: a full queue drops its oldest ordinary datagram, the
    /// lane's only once no ordinary one is left.
    #[test]
    fn make_space_for_drops_ordinary_datagrams_first() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(datagram(10));
        state.outgoing.push_priority(datagram(4));
        state.outgoing.push_back(datagram(11));
        let meta = size_of::<Datagram>();
        state.make_space_for(10, 25 + 3 * meta);
        assert_eq!(lens(&state), [4, 11]);
        assert_eq!(state.outgoing.priority, 1);
        state.make_space_for(10, 4 + 2 * meta);
        assert!(state.outgoing.is_empty());
        assert_eq!(
            (state.outgoing.priority, state.outgoing.priority_bytes),
            (0, 0)
        );
    }

    /// XRAY-PATCH 51: a priority datagram too large for the packet stays at
    /// the head of its lane.
    #[test]
    fn a_priority_datagram_that_does_not_fit_stays_in_its_lane() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(datagram(10));
        state.outgoing.push_priority(datagram(50));
        let mut buf = Vec::new();
        assert!(!state.write(&mut buf, 20));
        assert!(buf.is_empty());
        assert_eq!(lens(&state), [50, 10]);
        assert_eq!(state.outgoing.priority, 1);
        assert!(state.write(&mut buf, 100));
        assert_eq!(state.outgoing.priority, 0);
        assert_eq!(lens(&state), [10]);
    }

    /// XRAY-PATCH 51: dropping oversized datagrams recounts the lane.
    #[test]
    fn drop_oversized_recounts_the_priority_lane() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(datagram(5));
        state.outgoing.push_priority(datagram(20));
        state.outgoing.push_priority(datagram(6));
        assert!(state.drop_oversized(10));
        assert_eq!(lens(&state), [6, 5]);
        assert_eq!(
            (state.outgoing.priority, state.outgoing.priority_bytes),
            (1, 6)
        );
    }

    /// XRAY-PATCH 51: the flag holds only while `f` runs, nested calls
    /// included.
    #[test]
    fn with_datagram_priority_sets_the_flag_for_its_call() {
        assert!(!PRIORITY.with(Cell::get));
        with_datagram_priority(|| {
            assert!(PRIORITY.with(Cell::get));
            with_datagram_priority(|| ());
            assert!(PRIORITY.with(Cell::get));
        });
        assert!(!PRIORITY.with(Cell::get));
    }

    #[test]
    fn make_space_for_accounts_for_new_datagram() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 7]),
        });
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 2]),
        });
        state.make_space_for(4, 10 + 2 * size_of::<Datagram>());

        assert_eq!(state.outgoing.queue.len(), 1);
        assert_eq!(state.outgoing.queue[0].data.len(), 2);
        assert_eq!(state.outgoing.payload_bytes, 2);
    }

    #[test]
    fn make_space_for_handles_overflowing_capacity_check() {
        let mut state = DatagramState::default();
        state.outgoing.queue.push_back(Datagram {
            data: Bytes::from_static(&[0]),
        });
        state.outgoing.payload_bytes = usize::MAX - 1;

        state.make_space_for(2, usize::MAX);

        assert!(state.outgoing.is_empty());
        assert_eq!(state.outgoing.payload_bytes, usize::MAX - 2);
    }

    #[test]
    fn make_space_for_accounts_for_empty_datagram_metadata() {
        let mut state = DatagramState::default();
        for _ in 0..2 {
            state.outgoing.push_back(Datagram { data: Bytes::new() });
        }
        let window = 2 * size_of::<Datagram>();

        assert!(!state.has_send_buffer_space(0, window));
        state.make_space_for(0, window);
        assert_eq!(state.outgoing.queue.len(), 1);
        assert!(state.has_send_buffer_space(0, window));
        state.outgoing.push_back(Datagram { data: Bytes::new() });
        assert_eq!(state.outgoing.memory_used(), window);
    }

    #[test]
    fn send_buffer_space_handles_metadata_overflow() {
        assert!(!DatagramState::default().has_send_buffer_space(usize::MAX, usize::MAX));
    }

    #[test]
    fn drop_oversized_keeps_datagrams_at_limit() {
        let mut state = DatagramState::default();
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 10]),
        });
        state.outgoing.push_back(Datagram {
            data: Bytes::from_static(&[0; 11]),
        });

        assert!(state.drop_oversized(10));

        assert_eq!(state.outgoing.queue.len(), 1);
        assert_eq!(state.outgoing.queue[0].data.len(), 10);
        assert_eq!(state.outgoing.payload_bytes, 10);
    }
}

/// Errors that can arise when sending a datagram
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum SendDatagramError {
    /// The peer does not support receiving datagram frames
    #[error("datagrams not supported by peer")]
    UnsupportedByPeer,
    /// Datagram support is disabled locally
    #[error("datagram support disabled")]
    Disabled,
    /// The datagram is larger than the connection can currently accommodate
    ///
    /// Indicates that the path MTU minus overhead or the limit advertised by the peer has been
    /// exceeded.
    #[error("datagram too large")]
    TooLarge,
    /// Send would block
    #[error("datagram send blocked")]
    Blocked(Bytes),
}
