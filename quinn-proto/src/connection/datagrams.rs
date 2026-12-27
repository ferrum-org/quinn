use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    vec,
};

use bytes::Bytes;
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
        let (max, capacity) = self.limits()?;
        let message = Message::from(data);
        if message.first.len() > max || message.size() > capacity {
            return Err(SendDatagramError::TooLarge);
        }
        let datagrams = &mut self.conn.datagrams;
        if !drop && datagrams.outgoing.used() + message.size() > capacity {
            datagrams.send_blocked = true;
            return Err(SendDatagramError::Blocked(message.first));
        }
        datagrams.outgoing.push(message, false, capacity);
        Ok(())
    }

    /// Queue the `fragments` of one message of `flow` for immediate transmission
    ///
    /// A flow that lately sent little goes ahead of the others. A full queue discards its oldest
    /// message, whole, or the oldest of `flow` if that has long held most of it.
    pub fn send_message(
        &mut self,
        now: Instant,
        flow: &mut DatagramFlow,
        fragments: impl IntoIterator<Item = Bytes>,
    ) -> Result<(), SendDatagramError> {
        let (max, capacity) = self.limits()?;
        let mut fragments = fragments.into_iter();
        let Some(first) = fragments.next() else {
            return Ok(());
        };
        let mut message = Message::from(first);
        message.rest = fragments.collect();
        if message.is_larger_than(max) || message.size() > capacity {
            return Err(SendDatagramError::TooLarge);
        }
        let outgoing = &mut self.conn.datagrams.outgoing;
        outgoing.push_of(flow, now, message, capacity);
        Ok(())
    }

    fn limits(&self) -> Result<(usize, usize), SendDatagramError> {
        if self.conn.config.datagram_receive_buffer_size.is_none() {
            return Err(SendDatagramError::Disabled);
        }
        let max = self
            .max_size()
            .ok_or(SendDatagramError::UnsupportedByPeer)?;
        Ok((max, self.conn.config.datagram_send_buffer_size))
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
            .saturating_sub(self.conn.datagrams.outgoing.used())
            .saturating_sub(size_of::<Datagram>())
    }
}

#[derive(Default)]
pub(super) struct DatagramState {
    pub(super) incoming: DatagramBuffer,
    pub(super) outgoing: DatagramQueue,
    pub(super) send_blocked: bool,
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
        let before = self.outgoing.used();
        self.outgoing.ahead.drop_oversized(max_payload);
        self.outgoing.others.drop_oversized(max_payload);
        self.outgoing.used() != before
    }

    /// Attempt to write a datagram frame into `buf`, consuming it from `self.outgoing`
    ///
    /// Returns whether a frame was written. At most `max_size` bytes will be written, including
    /// framing.
    pub(super) fn write(&mut self, buf: &mut Vec<u8>, max_size: usize) -> bool {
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

const TURN: usize = 1200;
const LITTLE: usize = 11 * 1024;
const LATELY: Duration = Duration::from_millis(500);
const KEY_FRAME: Duration = Duration::from_millis(100);
const KEPT_CAPACITY: usize = 64;

fn queued_size(data: &Bytes) -> usize {
    data.len() + size_of::<Datagram>()
}

/// What tells the messages of one sender from those of others: see
/// [`Datagrams::send_message`]
#[derive(Debug)]
pub struct DatagramFlow {
    held: Arc<AtomicUsize>,
    sent: usize,
    since: Instant,
    sends_much: bool,
    waits_with_others: bool,
    fills_queue_since: Option<Instant>,
}

impl DatagramFlow {
    /// A flow that has sent nothing yet
    pub fn new(now: Instant) -> Self {
        Self {
            held: Arc::default(),
            sent: 0,
            since: now,
            sends_much: false,
            waits_with_others: false,
            fills_queue_since: None,
        }
    }

    fn goes_ahead(&mut self, now: Instant, size: usize) -> bool {
        self.sent += size;
        if self.sent > LITTLE {
            self.sends_much = now.saturating_duration_since(self.since) < LATELY;
            self.since = now;
            self.sent = 0;
        }
        self.waits_with_others =
            self.sends_much || self.waits_with_others && self.held.load(Relaxed) > 0;
        !self.waits_with_others
    }

    fn floods(&mut self, now: Instant, capacity: usize) -> bool {
        if self.held.load(Relaxed) <= capacity / 4 * 3 {
            self.fills_queue_since = None;
            return false;
        }
        let since = *self.fills_queue_since.get_or_insert(now);
        now.saturating_duration_since(since) >= KEY_FRAME
    }
}

struct Message {
    first: Bytes,
    rest: Vec<Bytes>,
    held_by_flow: Option<Arc<AtomicUsize>>,
}

impl From<Bytes> for Message {
    fn from(first: Bytes) -> Self {
        Self {
            first,
            rest: Vec::new(),
            held_by_flow: None,
        }
    }
}

impl Message {
    fn size(&self) -> usize {
        queued_size(&self.first) + self.rest.iter().map(queued_size).sum::<usize>()
    }

    fn is_larger_than(&self, max: usize) -> bool {
        self.first.len() > max || self.rest.iter().any(|x| x.len() > max)
    }

    fn payload(&self) -> usize {
        self.first.len() + self.rest.iter().map(Bytes::len).sum::<usize>()
    }

    fn leaves_flow(&self) {
        if let Some(held) = &self.held_by_flow {
            held.store(held.load(Relaxed) - self.size(), Relaxed);
        }
    }
}

#[derive(Default)]
struct Lane {
    rest_of_message: vec::IntoIter<Bytes>,
    messages: VecDeque<Message>,
    used: usize,
}

impl Lane {
    fn next(&self) -> Option<&Bytes> {
        let rest = self.rest_of_message.as_slice().first();
        rest.or_else(|| self.messages.front().map(|x| &x.first))
    }

    fn pop(&mut self) -> Option<Bytes> {
        let data = match self.rest_of_message.next() {
            Some(data) => data,
            None => {
                let message = self.messages.pop_front()?;
                message.leaves_flow();
                if !message.rest.is_empty() {
                    self.rest_of_message = message.rest.into_iter();
                }
                message.first
            }
        };
        self.used -= queued_size(&data);
        if self.used == 0 && self.messages.capacity() > KEPT_CAPACITY {
            self.messages = VecDeque::new();
        }
        Some(data)
    }

    fn drop_message(&mut self, index: usize) -> bool {
        let Some(message) = self.messages.remove(index) else {
            return false;
        };
        trace!(size = message.size(), "dropping an outgoing message");
        message.leaves_flow();
        self.used -= message.size();
        true
    }

    fn move_messages(&mut self, which: impl Fn(&Message) -> bool, to: &mut Self) {
        let (moved, kept): (VecDeque<_>, VecDeque<_>) = std::mem::take(&mut self.messages)
            .into_iter()
            .partition(which);
        self.messages = kept;
        let size = moved.iter().map(Message::size).sum::<usize>();
        self.used -= size;
        to.used += size;
        to.messages.extend(moved);
    }

    fn drop_oversized(&mut self, max: usize) {
        if self
            .rest_of_message
            .as_slice()
            .iter()
            .any(|x| x.len() > max)
        {
            let rest = std::mem::take(&mut self.rest_of_message);
            self.used -= rest.map(|x| queued_size(&x)).sum::<usize>();
        }
        self.messages.retain(|message| {
            let fits = !message.is_larger_than(max);
            if !fits {
                message.leaves_flow();
                self.used -= message.size();
            }
            fits
        });
    }
}

#[derive(Default)]
pub(super) struct DatagramQueue {
    ahead: Lane,
    others: Lane,
    sent_ahead: usize,
}

impl DatagramQueue {
    fn used(&self) -> usize {
        self.ahead.used + self.others.used
    }

    fn push_of(
        &mut self,
        flow: &mut DatagramFlow,
        now: Instant,
        mut message: Message,
        capacity: usize,
    ) {
        let size = message.size();
        let was_ahead = !flow.waits_with_others;
        let is_ahead = flow.goes_ahead(now, message.payload());
        let held = flow.held.clone();
        let is_own = |x: &Message| {
            let of = x.held_by_flow.as_ref();
            of.is_some_and(|of| Arc::ptr_eq(of, &held))
        };
        if was_ahead && !is_ahead && held.load(Relaxed) > 0 {
            self.ahead.move_messages(is_own, &mut self.others);
        }
        while flow.floods(now, capacity) && self.used() + size > capacity {
            let Some(oldest) = self.others.messages.iter().position(is_own) else {
                break;
            };
            self.others.drop_message(oldest);
        }
        held.store(held.load(Relaxed) + size, Relaxed);
        message.held_by_flow = Some(held);
        self.push(message, is_ahead, capacity);
    }

    fn push(&mut self, message: Message, is_ahead: bool, capacity: usize) {
        let size = message.size();
        while self.used() + size > capacity {
            let longer = if self.ahead.used > self.others.used {
                &mut self.ahead
            } else {
                &mut self.others
            };
            if !longer.drop_message(0) {
                message.leaves_flow();
                return;
            }
        }
        let lane = if is_ahead {
            &mut self.ahead
        } else {
            &mut self.others
        };
        lane.used += size;
        lane.messages.push_back(message);
    }

    fn sends_ahead(&self) -> bool {
        self.ahead.used > 0 && (self.sent_ahead < TURN || self.others.used == 0)
    }

    fn pop(&mut self) -> Option<Bytes> {
        if self.sends_ahead() {
            let data = self.ahead.pop()?;
            self.sent_ahead += queued_size(&data);
            Some(data)
        } else {
            self.sent_ahead = 0;
            self.others.pop()
        }
    }

    pub(super) fn can_send_1rtt(&self, max_size: usize) -> bool {
        let lane = if self.sends_ahead() {
            &self.ahead
        } else {
            &self.others
        };
        lane.next()
            .is_some_and(|data| Datagram::framed_size(data) <= max_size)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.used() == 0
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

    const CAPACITY: usize = 100_000;

    struct Sender {
        flow: DatagramFlow,
        name: u8,
    }

    impl Sender {
        fn new(name: u8, now: Instant) -> Self {
            let flow = DatagramFlow::new(now);
            Self { flow, name }
        }

        fn send(&mut self, queue: &mut DatagramQueue, now: Instant, fragments: &[usize]) {
            let mut fragments = fragments.iter().map(|x| Bytes::from(vec![self.name; *x]));
            let mut message = Message::from(fragments.next().unwrap());
            message.rest = fragments.collect();
            queue.push_of(&mut self.flow, now, message, CAPACITY);
        }
    }

    fn sent(queue: &mut DatagramQueue) -> Vec<u8> {
        std::iter::from_fn(|| queue.pop()).map(|x| x[0]).collect()
    }

    #[test]
    fn flows_that_send_little_go_ahead_a_packet_at_a_time() {
        let now = Instant::now();
        let mut queue = DatagramQueue::default();
        let (mut call, mut bulk) = (Sender::new(1, now), Sender::new(2, now));
        for _ in 0..30 {
            bulk.send(&mut queue, now, &[1000]);
        }
        while queue.ahead.used > 0 {
            queue.pop();
        }
        assert_eq!(queue.pop().unwrap()[0], 2);
        for _ in 0..16 {
            call.send(&mut queue, now, &[TURN / 8]);
        }
        let sent = sent(&mut queue);
        let turns: Vec<_> = sent
            .chunk_by(|a, b| a == b)
            .map(|x| (x[0], x.len()))
            .collect();
        assert_eq!(turns[..4], [(1, 7), (2, 1), (1, 7), (2, 1)]);
    }

    #[test]
    fn a_flow_is_judged_by_what_it_lately_sent_and_stays_in_order() {
        let start = Instant::now();
        let mut queue = DatagramQueue::default();
        let mut flow = Sender::new(1, start);
        for size in 1000..1020 {
            flow.send(&mut queue, start, &[size]);
        }
        assert!(queue.ahead.used == 0 && queue.others.used > 0);
        assert_eq!(queue.pop().unwrap().len(), 1000);
        let sizes = std::iter::from_fn(|| queue.pop()).map(|x| x.len());
        assert!(sizes.eq(1001..1020));
        flow.send(&mut queue, start, &[1000]);
        let later = start + 4 * LATELY;
        for _ in 0..8 {
            flow.send(&mut queue, later, &[1000]);
        }
        assert!(!flow.flow.sends_much);
        let before = queue.ahead.used;
        flow.send(&mut queue, later, &[1000]);
        assert_eq!(queue.ahead.used, before, "overtakes what it sent before");
        sent(&mut queue);
        flow.send(&mut queue, later, &[1000]);
        assert!(queue.ahead.used > 0);
    }

    #[test]
    fn a_call_goes_ahead_however_long_it_lasts() {
        let start = Instant::now();
        for (size, a_second) in [(200, 50), (350, 50), (190, 100)] {
            let mut queue = DatagramQueue::default();
            let mut call = Sender::new(1, start);
            for n in 0..10 * a_second {
                let now = start + n * Duration::from_secs(1) / a_second;
                call.send(&mut queue, now, &[size]);
                assert_eq!(queue.others.used, 0, "{size} after {:?}", now - start);
                queue.pop();
            }
        }
    }

    #[test]
    fn a_full_queue_drops_its_oldest_messages_whole() {
        let now = Instant::now();
        let mut queue = DatagramQueue::default();
        let mut flows: Vec<_> = (0..10).map(|name| Sender::new(name, now)).collect();
        for flow in &mut flows {
            flow.flow.sends_much = true;
        }
        let mut fill = |queue: &mut DatagramQueue, range: std::ops::Range<usize>| {
            for flow in &mut flows[range] {
                for _ in 0..5 {
                    flow.send(queue, now, &[1000; 4]);
                }
            }
        };
        fill(&mut queue, 0..5);
        assert_eq!(queue.pop().unwrap()[0], 0);
        fill(&mut queue, 5..10);
        assert!(queue.used() <= CAPACITY);
        let sent = sent(&mut queue);
        assert_eq!(sent[..3], [0; 3], "the message being sent is cut");
        assert!(sent[3..].chunks(4).all(|x| x.len() == 4 && x[0] == x[3]));
        assert!(sent.len() > 90 && sent[3] >= 5, "{sent:?}");
        assert_eq!(flows[0].flow.held.load(Relaxed), 0);
    }

    #[test]
    fn a_flood_that_fills_the_queue_loses_its_own_oldest() {
        let start = Instant::now();
        let mut queue = DatagramQueue::default();
        let (mut bulk, mut video) = (Sender::new(1, start), Sender::new(2, start));
        let mut arrived = 0;
        for n in 0..5000 {
            let now = start + n * Duration::from_micros(200);
            if n % 250 == 0 {
                video.send(&mut queue, now, &[1000]);
            }
            bulk.send(&mut queue, now, &[1000]);
            if n % 10 == 0 {
                arrived += usize::from(queue.pop().unwrap()[0] == 2);
            }
        }
        bulk.send(&mut queue, start + LATELY * 2, &[1001]);
        let left: Vec<_> = std::iter::from_fn(|| queue.pop()).collect();
        assert_eq!(left.last().unwrap().len(), 1001, "the newest is dropped");
        arrived += left.iter().filter(|x| x[0] == 2).count();
        assert!(arrived >= 18, "{arrived} of 20");
    }

    #[test]
    fn a_key_frame_of_a_video_is_no_flood() {
        let start = Instant::now();
        let mut queue = DatagramQueue::default();
        let (mut others, mut video) = (Sender::new(1, start), Sender::new(2, start));
        for second in 0..3 {
            let now = start + Duration::from_secs(second);
            for _ in 0..60 {
                others.send(&mut queue, now, &[1000]);
            }
            for _ in 0..90 {
                video.send(&mut queue, now, &[1000]);
            }
            let sent = sent(&mut queue);
            assert_eq!(sent.iter().filter(|x| **x == 2).count(), 90, "{second}");
            video.send(&mut queue, now + LATELY, &[1000]);
            queue.pop();
        }
    }

    #[test]
    fn many_flows_that_send_little_push_out_none_that_sends_much() {
        let now = Instant::now();
        let mut queue = DatagramQueue::default();
        let mut video = Sender::new(0, now);
        video.flow.sends_much = true;
        for _ in 0..20 {
            video.send(&mut queue, now, &[1000]);
        }
        for _ in 0..200 {
            Sender::new(1, now).send(&mut queue, now, &[TURN]);
        }
        let sent = sent(&mut queue);
        assert_eq!(sent.iter().filter(|x| **x == 0).count(), 20);
        assert_eq!(sent[..40].iter().filter(|x| **x == 0).count(), 20);
    }

    #[test]
    fn an_emptied_queue_keeps_no_memory_of_a_burst() {
        let mut queue = DatagramQueue::default();
        for _ in 0..1000 {
            queue.push(Bytes::from_static(&[0]).into(), false, CAPACITY);
        }
        sent(&mut queue);
        assert!(queue.others.messages.capacity() <= 64);
    }

    #[test]
    fn drop_oversized_keeps_datagrams_at_limit() {
        let now = Instant::now();
        let mut state = DatagramState::default();
        let mut flow = Sender::new(1, now);
        for fragments in [&[11, 10, 11][..], &[10, 10], &[10, 11]] {
            flow.send(&mut state.outgoing, now, fragments);
        }
        state.outgoing.pop();

        assert!(state.drop_oversized(10));
        assert!(!state.drop_oversized(10));
        assert_eq!(state.outgoing.used(), 2 * (10 + size_of::<Datagram>()));
        assert_eq!(flow.flow.held.load(Relaxed), state.outgoing.used());
        assert_eq!(sent(&mut state.outgoing).len(), 2);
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
