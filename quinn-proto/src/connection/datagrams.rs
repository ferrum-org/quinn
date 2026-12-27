use std::{
    collections::{BTreeSet, VecDeque},
    iter, mem,
};

use bytes::Bytes;
use rustc_hash::FxHashMap;
use thiserror::Error;
use tracing::{debug, trace};

use super::{Connection, Event};
use crate::{
    Duration, Instant, TransportError,
    frame::{Datagram, FrameStruct},
};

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
        let capacity = self.check(std::slice::from_ref(&data))?;
        let size = queued_size(&data);
        let datagrams = &mut self.conn.datagrams;
        let outgoing = &mut datagrams.outgoing;
        let full = outgoing.used + size > capacity;
        if !drop
            && (outgoing.holds_past(0, size, self.conn.config.datagram_wait_buffer_size)
                || full && outgoing.is_past_share(0, size, capacity))
        {
            datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(data));
        }
        if outgoing.make_room(0, size, capacity) {
            outgoing.push(None, 0, [data]);
        }
        Ok(())
    }

    /// Queue the `fragments` of one message of `flow` for immediate transmission
    ///
    /// Flows take turns, and one that lately sent little goes first. To make space the oldest
    /// messages are discarded whole: `flow`'s own if it holds more than its share of the queue,
    /// the largest flow's otherwise. [`send`](Self::send) queues for flow 0, which only its own
    /// datagrams push out; a message that finds no other space is discarded itself.
    pub fn send_message(
        &mut self,
        now: Instant,
        flow: u32,
        fragments: impl AsRef<[Bytes]> + IntoIterator<Item = Bytes>,
    ) -> Result<(), SendDatagramError> {
        let capacity = self.check(fragments.as_ref())?;
        let size = fragments.as_ref().iter().map(queued_size).sum();
        let outgoing = &mut self.conn.datagrams.outgoing;
        if outgoing.make_room(flow, size, capacity) {
            outgoing.push(Some(now), flow, fragments);
        }
        Ok(())
    }

    fn check(&self, fragments: &[Bytes]) -> Result<usize, SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        let capacity = self.conn.config.datagram_send_buffer_size;
        if fragments.iter().any(|data| data.len() > max)
            || fragments.iter().map(queued_size).sum::<usize>() > capacity
        {
            return Err(SendDatagramError::TooLarge);
        }
        Ok(capacity)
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
        let max_size = self.conn.path.current_mtu() as usize
            - self.conn.predict_1rtt_overhead(None)
            - Datagram::SIZE_BOUND;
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
    pub fn send_buffer_space(&self) -> usize {
        self.conn
            .config
            .datagram_send_buffer_size
            .saturating_sub(self.conn.datagrams.outgoing.used)
            .saturating_sub(size_of::<Datagram>())
    }
}

#[derive(Default)]
pub(super) struct DatagramState {
    pub(super) incoming: DatagramBuffer,
    pub(super) outgoing: FairQueue,
    pub(super) send_blocked: bool,
    pub(super) streams_waited: u8,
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

    /// Discard outgoing datagrams with a payload larger than `max_payload` bytes
    ///
    /// Returns whether any datagrams were dropped.
    ///
    /// Used to ensure that reductions in MTU don't get us stuck in a state where we have a datagram
    /// queued but can't send it.
    pub(super) fn drop_oversized(&mut self, max_payload: usize) -> bool {
        self.outgoing.retain(|data| data.len() <= max_payload)
    }

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write(&mut self, now: Instant, buf: &mut Vec<u8>, max_size: usize) -> bool {
        self.outgoing.drop_late(now);
        if !self
            .outgoing
            .can_send_1rtt(max_size.saturating_sub(buf.len()))
        {
            // Future work: we could be more clever about cramming small datagrams into
            // mostly-full packets when a larger one is queued first
            return false;
        }
        let Some(data) = self.outgoing.pop() else {
            return false;
        };
        trace!(len = data.len(), "DATAGRAM");
        Datagram { data }.encode(true, buf);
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
}

impl DatagramBuffer {
    fn push_back(&mut self, datagram: Datagram) {
        self.payload_bytes += datagram.data.len();
        self.queue.push_back(datagram);
    }

    fn pop_front(&mut self) -> Option<Datagram> {
        let datagram = self.queue.pop_front()?;
        self.payload_bytes -= datagram.data.len();
        Some(datagram)
    }

    fn memory_used(&self) -> usize {
        self.payload_bytes
            .saturating_add(self.queue.len() * size_of::<Datagram>())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

pub(super) const PACKETS_BEFORE_STREAMS: u8 = 3;
const CREDIT: u64 = 8 * 1024;
const STANDING: Duration = Duration::from_millis(500);
const LATE: Duration = Duration::from_millis(50);
const KEPT_CAPACITY: usize = 64;

fn queued_size(data: &Bytes) -> usize {
    data.len() + size_of::<Datagram>()
}

fn is_past(since: Option<Instant>, limit: Duration, now: Instant) -> bool {
    since.is_some_and(|since| now.saturating_duration_since(since) > limit)
}

struct Queued {
    data: Bytes,
    starts_message: bool,
    queued_at: Option<Instant>,
}

#[derive(Default)]
struct Flow {
    id: u32,
    queue: VecDeque<Queued>,
    used: usize,
    sent: u64,
    waits_since: Option<Instant>,
}

impl Flow {
    fn turn(&self) -> (u64, u32) {
        let credit = if self.queue.is_empty() { CREDIT } else { 0 };
        (self.sent + credit, self.id)
    }

    fn pop(&mut self) -> Option<Bytes> {
        let data = self.queue.pop_front()?.data;
        self.used -= queued_size(&data);
        Some(data)
    }

    fn drop_message(&mut self) {
        while self.pop().is_some() && self.queue.front().is_some_and(|x| !x.starts_message) {}
    }

    fn drop_late(&mut self, now: Instant) {
        while self
            .queue
            .front()
            .is_some_and(|x| x.starts_message && is_past(x.queued_at, LATE, now))
            && self.queue.iter().skip(1).any(|x| x.starts_message)
        {
            self.drop_message();
        }
    }
}

#[derive(Default)]
pub(super) struct FairQueue {
    first: Flow,
    others: FxHashMap<u32, Flow>,
    turns: BTreeSet<(u64, u32)>,
    turn: u64,
    used: usize,
}

impl FairQueue {
    fn change<R>(&mut self, id: u32, change: impl FnOnce(&mut Flow) -> R) -> R {
        let is_first = id == self.first.id;
        let flow = if is_first {
            &mut self.first
        } else {
            self.others.entry(id).or_insert_with(|| Flow {
                id,
                sent: self.turn.saturating_sub(CREDIT),
                ..Flow::default()
            })
        };
        let (turn, used) = (flow.turn(), flow.used);
        let result = change(flow);
        self.used = self.used - used + flow.used;
        if !is_first {
            self.turns.remove(&turn);
            self.turns.insert(flow.turn());
        }
        self.find_first();
        result
    }

    fn find_first(&mut self) {
        loop {
            let turn = self.first.turn();
            let is_idle = self.first.queue.is_empty();
            let is_gone = is_idle && turn.0 <= self.turn;
            let is_behind = self.turns.first().is_some_and(|next| *next < turn);
            if !is_gone && is_behind {
                let first = self.take_next().unwrap_or_default();
                let behind = mem::replace(&mut self.first, first);
                self.turns.insert(turn);
                self.others.insert(behind.id, behind);
                continue;
            }
            if !is_idle {
                return;
            }
            self.turn = self.turn.max(turn.0);
            let Some(next) = self.take_next() else {
                if self.first.queue.capacity() > KEPT_CAPACITY {
                    self.first.queue = VecDeque::new();
                }
                if self.others.capacity() > KEPT_CAPACITY {
                    self.others = FxHashMap::default();
                }
                return;
            };
            self.first = next;
        }
    }

    fn take_next(&mut self) -> Option<Flow> {
        let (_, id) = self.turns.pop_first()?;
        self.others.remove(&id)
    }

    fn push(
        &mut self,
        now: Option<Instant>,
        flow: u32,
        fragments: impl IntoIterator<Item = Bytes>,
    ) {
        self.change(flow, |flow| {
            if flow.queue.is_empty() {
                flow.waits_since = now;
            }
            for (i, data) in fragments.into_iter().enumerate() {
                flow.used += queued_size(&data);
                flow.queue.push_back(Queued {
                    data,
                    starts_message: i == 0,
                    queued_at: now,
                });
            }
        });
    }

    fn flow(&self, id: u32) -> Option<&Flow> {
        if id == self.first.id {
            Some(&self.first)
        } else {
            self.others.get(&id)
        }
    }

    fn holds_past(&self, flow: u32, size: usize, limit: usize) -> bool {
        let held = self.flow(flow).map_or(0, |flow| flow.used);
        held > 0 && held + size > limit
    }

    fn is_past_share(&self, flow: u32, size: usize, capacity: usize) -> bool {
        self.holds_past(flow, size, capacity / (1 + self.others.len()))
    }

    fn make_room(&mut self, flow: u32, size: usize, capacity: usize) -> bool {
        while self.used + size > capacity {
            let victim = if self.is_past_share(flow, size, capacity) {
                flow
            } else {
                let flows = iter::once(&self.first).chain(self.others.values());
                let others = flows.filter(|x| x.id != 0 && x.used > 0);
                let Some(largest) = others.max_by_key(|x| x.used) else {
                    return false;
                };
                largest.id
            };
            trace!(flow = victim, "dropping an outgoing datagram message");
            self.change(victim, Flow::drop_message);
        }
        true
    }

    fn drop_late(&mut self, now: Instant) {
        if is_past(self.first.waits_since, STANDING, now) {
            self.change(self.first.id, |flow| flow.drop_late(now));
        }
    }

    fn pop(&mut self) -> Option<Bytes> {
        self.turn = self.turn.max(self.first.sent);
        self.change(self.first.id, |flow| {
            let data = flow.pop()?;
            flow.sent += queued_size(&data) as u64;
            Some(data)
        })
    }

    fn retain(&mut self, keep: impl Fn(&Bytes) -> bool) -> bool {
        let before = self.used;
        let flows: Vec<u32> = self.others.keys().copied().collect();
        for flow in flows.into_iter().chain([self.first.id]) {
            self.change(flow, |flow| {
                flow.queue.retain(|x| keep(&x.data));
                flow.used = flow.queue.iter().map(|x| queued_size(&x.data)).sum();
            });
        }
        self.used != before
    }

    pub(super) fn can_send_1rtt(&self, max_size: usize) -> bool {
        let next = self.first.queue.front();
        next.is_some_and(|x| Datagram::framed_size(&x.data) <= max_size)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.used == 0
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

    fn sent(queue: &mut FairQueue, bytes: usize) -> FxHashMap<u8, usize> {
        let mut sent = FxHashMap::default();
        let mut left = bytes;
        while let Some(data) = (left > 0).then(|| queue.pop()).flatten() {
            left = left.saturating_sub(data.len());
            *sent.entry(data[0]).or_default() += data.len();
        }
        sent
    }

    fn message(flow: u8, fragments: usize) -> Vec<Bytes> {
        vec![Bytes::from(vec![flow; 1000]); fragments]
    }

    fn offer(queue: &mut FairQueue, flow: u8, fragments: usize, capacity: usize) {
        let message = message(flow, fragments);
        let size = message.iter().map(queued_size).sum();
        if queue.make_room(flow.into(), size, capacity) {
            queue.push(None, flow.into(), message);
        }
    }

    #[test]
    fn an_emptied_queue_keeps_no_memory_of_a_burst() {
        for flows in [1, 1000] {
            let mut queue = FairQueue::default();
            for i in 0..2000 {
                queue.push(None, i % flows, message(1, 1));
            }
            while queue.pop().is_some() {}
            let kept = [queue.others.capacity(), queue.first.queue.capacity()];
            assert!(kept.iter().all(|x| *x <= KEPT_CAPACITY), "{kept:?}");
        }
    }

    #[test]
    fn a_flow_that_sent_little_goes_ahead_of_one_that_waits() {
        let mut queue = FairQueue::default();
        for _ in 0..100 {
            queue.push(None, 1, message(1, 1));
        }
        for _ in 0..20 {
            queue.pop();
        }
        for _ in 0..20 {
            for _ in 0..10 {
                queue.push(None, 2, [Bytes::from_static(&[2; 160])]);
            }
            for _ in 0..10 {
                assert_eq!(queue.pop().unwrap()[0], 2);
            }
            for _ in 0..3 {
                assert_eq!(queue.pop().unwrap()[0], 1);
            }
        }
    }

    #[test]
    fn flows_that_wait_share_alike_however_they_send() {
        let mut queue = FairQueue::default();
        for _ in 0..300 {
            queue.push(None, 1, message(1, 1));
        }
        let mut pops = [0_u32; 2];
        for _ in 0..200 {
            queue.push(None, 2, message(2, 1));
            pops[usize::from(queue.pop().unwrap()[0] - 1)] += 1;
        }
        assert!(pops[0].abs_diff(pops[1]) <= 10, "{pops:?}");
    }

    #[test]
    fn a_full_queue_drops_whole_messages_of_the_flow_past_its_share() {
        let mut queue = FairQueue::default();
        let capacity = 100_000;
        for _ in 0..200 {
            offer(&mut queue, 1, 3, capacity);
        }
        for _ in 0..10 {
            offer(&mut queue, 2, 1, capacity);
        }
        for _ in 0..200 {
            offer(&mut queue, 1, 3, capacity);
        }
        assert!(queue.used <= capacity);
        assert_eq!(queue.flow(2).unwrap().queue.len(), 10);
        assert_eq!(queue.flow(1).unwrap().queue.len() % 3, 0);
        assert!(queue.flow(1).unwrap().queue[0].starts_message);
        assert_eq!(sent(&mut queue, usize::MAX)[&2], 10_000);
        assert!(queue.is_empty() && queue.others.is_empty() && queue.turns.is_empty());
    }

    #[test]
    fn a_full_queue_keeps_what_waited_for_room() {
        let mut queue = FairQueue::default();
        let capacity = 50_000;
        for _ in 0..40 {
            offer(&mut queue, 0, 1, capacity);
        }
        for flow in 1..=50 {
            offer(&mut queue, flow, 2, capacity);
        }
        assert!(queue.used <= capacity);
        assert_eq!(queue.flow(0).unwrap().queue.len(), 40);
    }

    #[test]
    fn a_flow_that_never_empties_drops_what_waited_too_long() {
        let start = Instant::now();
        let mut queue = FairQueue::default();
        let mut waited = Vec::new();
        for ms in 0..2000 {
            let now = start + Duration::from_millis(ms);
            queue.push(Some(now), 1, message(1, 2));
            queue.drop_late(now);
            let head = queue.flow(1).unwrap().queue.front().unwrap();
            waited.push(now - head.queued_at.unwrap());
            queue.pop();
        }
        assert!(waited[..500].iter().any(|waited| *waited > 2 * LATE));
        assert!(
            waited[600..]
                .iter()
                .all(|waited| *waited <= LATE + Duration::from_millis(2))
        );
    }

    #[test]
    fn drop_oversized_keeps_datagrams_at_limit() {
        let mut state = DatagramState::default();
        state.outgoing.push(None, 1, [Bytes::from_static(&[1; 10])]);
        state.outgoing.push(None, 2, [Bytes::from_static(&[2; 11])]);

        assert!(state.drop_oversized(10));
        assert!(!state.drop_oversized(10));

        assert_eq!(state.outgoing.used, 10 + size_of::<Datagram>());
        assert_eq!(state.outgoing.pop().unwrap().len(), 10);
        assert!(state.outgoing.is_empty());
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
