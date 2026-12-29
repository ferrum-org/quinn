use std::collections::hash_map::Entry;
use std::mem;

use thiserror::Error;
use tracing::debug;

use super::budget::{Earned, Lender, Loan};
use super::state::get_or_insert_recv;
use super::{ClosedStream, Retransmits, ShouldTransmit, StreamId, StreamsState};
use crate::connection::assembler::{Assembler, Chunk, IllegalOrderedRead};
use crate::connection::streams::state::StreamRecv;
use crate::{Dir, Duration, Instant, TIMER_GRANULARITY, TransportError, VarInt, frame};

#[derive(Debug, Default)]
pub(super) struct Recv {
    // NB: when adding or removing fields, remember to update `reinit`.
    state: RecvState,
    pub(super) assembler: Assembler,
    sent_max_stream_data: u64,
    pub(super) end: u64,
    /// XRAY-PATCH 66: what comes before this is taken whatever is allowed.
    pub(super) fills_to: u64,
    announced_after: u64,
    pub(super) stopped: bool,
    /// XRAY-PATCH: the auto-tuned window, 0 until it grows past the configured one.
    window: u64,
    tuning: WindowTuning,
    /// XRAY-PATCH 47
    loan: Loan,
    pub(super) earned: Earned,
    pub(super) awaits_room: bool,
}

const READ_FOR_A_LITTLE_CREDIT: u64 = 512 << 10;
const A_LITTLE_CREDIT: u64 = 32 << 10;

impl Recv {
    pub(super) fn new(initial_max_data: u64) -> Box<Self> {
        Box::new(Self {
            state: RecvState::default(),
            assembler: Assembler::new(),
            sent_max_stream_data: initial_max_data,
            end: 0,
            fills_to: 0,
            announced_after: 0,
            stopped: false,
            window: 0,
            tuning: WindowTuning::default(),
            loan: Loan::default(),
            earned: Earned::default(),
            awaits_room: false,
        })
    }

    /// Reset to the initial state
    pub(super) fn reinit(&mut self, initial_max_data: u64) {
        self.state = RecvState::default();
        self.assembler.reinit();
        self.sent_max_stream_data = initial_max_data;
        self.end = 0;
        self.fills_to = 0;
        self.announced_after = 0;
        self.stopped = false;
        self.window = 0;
        self.tuning = WindowTuning::default();
        self.loan = Loan::default();
        self.earned = Earned::default();
        self.awaits_room = false;
    }

    /// Process a STREAM frame
    ///
    /// Return value is `(number_of_new_bytes_ingested, stream_is_closed)`
    pub(super) fn ingest(
        &mut self,
        frame: frame::Stream,
        payload_len: usize,
        received: u64,
        max_data: u64,
        counted: bool,
    ) -> Result<(u64, bool), TransportError> {
        let end = frame.offset + frame.data.len() as u64;
        if end >= 2u64.pow(62) {
            return Err(TransportError::FLOW_CONTROL_ERROR(
                "maximum stream offset too large",
            ));
        }

        if let Some(final_offset) = self.final_offset() {
            if end > final_offset || (frame.fin && end != final_offset) {
                debug!(end, final_offset, "final size error");
                return Err(TransportError::FINAL_SIZE_ERROR(""));
            }
        }

        let new_bytes = self.credit_consumed_by(end, received, max_data)?;

        // Stopped streams don't need to wait for the actual data, they just need to know
        // how much there was.
        if frame.fin && !self.stopped {
            if let RecvState::Recv { ref mut size } = self.state {
                *size = Some(end);
            }
        }

        self.end = self.end.max(end);
        // Don't bother storing data or releasing stream-level flow control credit if the stream's
        // already stopped
        if !self.stopped {
            let inserted = match counted {
                true => self.assembler.insert_copy(frame.offset, &frame.data),
                false => (self.assembler).insert(frame.offset, frame.data, payload_len),
            };
            inserted
                .map_err(|_| TransportError::INTERNAL_ERROR("too many gaps in stream buffer"))?;
        }

        Ok((new_bytes, frame.fin && self.stopped))
    }

    pub(super) fn stop(&mut self) -> Result<(u64, ShouldTransmit), ClosedStream> {
        if self.stopped {
            return Err(ClosedStream { _private: () });
        }

        // Issue flow control credit for unread data
        let held = self.held();
        let read_credits = held - self.loan.covered(held);
        self.stopped = true;
        self.assembler.clear();
        self.loan.release();
        self.earned.stop_pacing();
        // This may send a spurious STOP_SENDING if we've already received all data, but it's a bit
        // fiddly to distinguish that from the case where we've received a FIN but are missing some
        // data that the peer might still be trying to retransmit, in which case a STOP_SENDING is
        // still useful.
        Ok((read_credits, ShouldTransmit(self.is_receiving())))
    }

    /// Returns the window that should be advertised in a `MAX_STREAM_DATA` frame
    ///
    /// The method returns a tuple which consists of the window that should be
    /// announced, as well as a boolean parameter which indicates if a new
    /// transmission of the value is recommended. If the boolean value is
    /// `false` the new window should only be transmitted if a previous transmission
    /// had failed.
    pub(super) fn max_stream_data(&mut self, stream_receive_window: u64) -> (u64, ShouldTransmit) {
        let stream_receive_window = stream_receive_window.max(self.window);
        let max_stream_data = self.assembler.bytes_read() + stream_receive_window;

        // Only announce a window update if it's significant enough
        // to make it worthwhile sending a MAX_STREAM_DATA frame.
        // We use here a fraction of the configured stream receive window to make
        // the decision, and accommodate for streams using bigger windows requiring
        // less updates. A fixed size would also work - but it would need to be
        // smaller than `stream_receive_window` in order to make sure the stream
        // does not get stuck.
        let diff = max_stream_data - self.sent_max_stream_data;
        let transmit = self.can_send_flow_control() && diff >= (stream_receive_window / 8);
        (max_stream_data, ShouldTransmit(transmit))
    }

    /// XRAY-PATCH: auto-tunes the window up to `max` (see [`WindowTuning`]); returns it.
    pub(super) fn tune_window(
        &mut self,
        configured: u64,
        max: u64,
        now: Instant,
        rtt: Duration,
    ) -> u64 {
        let window = configured.max(self.window);
        self.window = self
            .tuning
            .tune(self.assembler.bytes_read(), window, max, now, rtt);
        self.window
    }

    /// XRAY-PATCH 47: the unread bytes the connection's window still answers for
    /// drop by the returned number once the account does.
    pub(super) fn hold(&mut self, lender: &Lender, new_bytes: u64, at: Option<Instant>) -> u64 {
        let held = self.held();
        (self.earned).holds(self.assembler.bytes_read(), self.end, at);
        let covered = self.loan.covered(held - new_bytes);
        self.loan.hold(lender, held);
        if !self.final_offset_unknown() {
            self.loan.close(held);
            self.earned.stop_pacing();
        }
        self.loan.covered(held) - covered
    }

    pub(super) fn weigh(&mut self, lender: &Lender) -> bool {
        self.loan.weigh(lender, self.assembler.memory() as u64)
    }

    /// XRAY-PATCH 47: whether the reader waits for `frame`, so that it is not held.
    pub(super) fn is_wanted(&self, frame: &frame::Stream) -> bool {
        let read = self.assembler.bytes_read();
        let end = frame.offset + frame.data.len() as u64;
        let is_next = frame.offset <= read && !self.assembler.has_next();
        self.stopped || !self.is_receiving() || end <= read || is_next
    }

    /// XRAY-PATCH 47: what the account answers for of the unread bytes.
    pub(super) fn covered(&self) -> u64 {
        self.loan.covered(self.held())
    }

    pub(super) fn settle(&mut self) {
        self.loan.settle(self.held());
    }

    /// XRAY-PATCH 47: whether the account was short of room for the unread bytes.
    pub(super) fn is_short(&self) -> bool {
        self.loan.is_short(self.held())
    }

    /// XRAY-PATCH 47: counts `read` bytes towards a larger window.
    pub(super) fn earn(&mut self, read: u64, first: u64, rtt: Duration) {
        let window = self.window(first).max(first);
        self.earned.read(read, first, window, rtt);
    }

    pub(super) fn widen_past_gap(&mut self, lender: &Lender, first: u64, most: u64) -> Option<u64> {
        let window = self.window(first).max(first);
        if !self.earned.is_dry() || self.held() <= window / 2 {
            return None;
        }
        self.earned.grow_past_gap(window);
        self.borrow_window(lender, most).then(|| self.window(most))
    }

    /// XRAY-PATCH 47: a stream that had only its `first` window goes on with the
    /// one the stream before it earned, `most` bytes past its own at the most;
    /// returns how far past.
    pub(super) fn inherit_window(&mut self, first: u64, window: u64, most: u64) -> u64 {
        match self.sent_max_stream_data == first {
            true => self.earned.inherit(window, most),
            false => 0,
        }
    }

    /// XRAY-PATCH 47: borrows the window earned, up to `most`; returns whether
    /// to announce it.
    pub(super) fn borrow_window(&mut self, lender: &Lender, most: u64) -> bool {
        let promised = self.sent_max_stream_data - self.assembler.bytes_read();
        let window = self.earned.window().min(most);
        let borrowed = window > self.earned.first();
        (self.loan).resize(lender, if borrowed { window } else { 0 }, promised);
        let window = self.window(most);
        window.saturating_sub(promised) >= window / 8
    }

    /// XRAY-PATCH 66: whether to announce the window that follows the reader; `None`:
    /// it does not.
    pub(super) fn follow_reader(&mut self, lender: &Lender, most: u64) -> Option<bool> {
        if !self.earned.follow_reader(lender, most) {
            return None;
        }
        let window = self.window(most);
        let more = self.announced_max(most) - self.sent_max_stream_data;
        Some(more >= window / 8 || more > 0 && self.has_read_much_unannounced())
    }

    /// The stream's window: XRAY-PATCH 47: what it earned and was lent of it,
    /// if its connection has an account.
    pub(super) fn window(&self, stream_receive_window: u64) -> u64 {
        if let Some(paced) = self.earned.paced() {
            return paced;
        }
        match (self.loan.window(), self.earned.first()) {
            (Some(lent), first) => self.earned.window().min(lent.max(first)),
            (None, 0) => stream_receive_window.max(self.window),
            (None, first) => first,
        }
    }

    /// The limit a `MAX_STREAM_DATA` frame announces.
    pub(super) fn announced_max(&self, stream_receive_window: u64) -> u64 {
        let due = match self.has_read_much_unannounced() {
            true => A_LITTLE_CREDIT,
            false => 0,
        };
        (self.assembler.bytes_read() + self.window(stream_receive_window))
            .max(self.sent_max_stream_data + due)
    }

    fn has_read_much_unannounced(&self) -> bool {
        let read = self.assembler.bytes_read() - self.announced_after;
        self.earned.paced().is_some() && read >= READ_FOR_A_LITTLE_CREDIT
    }

    pub(super) fn held_past_gap_since(&self, then: Instant) -> Option<u64> {
        let waits = self.has_stood_since(then) && !self.assembler.has_next();
        waits.then(|| self.loan.taken())
    }

    pub(super) fn has_stood_since(&self, then: Instant) -> bool {
        self.earned
            .has_stood_since(self.assembler.bytes_read(), then)
    }

    pub(super) fn held(&self) -> u64 {
        match self.is_receiving() && !self.stopped {
            true => self.end - self.assembler.bytes_read(),
            false => 0,
        }
    }

    /// XRAY-PATCH 66: what is buffered, with the gaps that are to be filled whatever is allowed.
    pub(super) fn kept(&self) -> u64 {
        match self.is_receiving() && !self.stopped {
            true => (self.fills_to.saturating_sub(self.assembler.bytes_read()))
                .max(self.assembler.buffered() as u64),
            false => 0,
        }
    }

    /// XRAY-PATCH 66: how much more the peer may send.
    pub(super) fn may_come(&self) -> u64 {
        match self.can_send_flow_control() {
            true => self.sent_max_stream_data.saturating_sub(self.end),
            false => 0,
        }
    }

    /// XRAY-PATCH 66: lets go of what there is if more was to come.
    pub(super) fn forget_unfinished(&mut self) {
        if (self.final_offset()).is_some_and(|end| self.assembler.has_all_to(end)) {
            return;
        }
        self.assembler.clear();
        self.fills_to = 0;
        self.loan.close(0);
        self.earned.stop_pacing();
    }

    /// Records that a `MAX_STREAM_DATA` announcing a certain window was sent
    ///
    /// This will suppress enqueuing further `MAX_STREAM_DATA` frames unless
    /// either the previous transmission was not acknowledged or the window
    /// further increased.
    pub(super) fn record_sent_max_stream_data(&mut self, sent_value: u64) {
        if sent_value > self.sent_max_stream_data {
            self.sent_max_stream_data = sent_value;
            self.announced_after = self.assembler.bytes_read();
        }
    }

    /// Whether the total amount of data that the peer will send on this stream is unknown
    ///
    /// True until we've received either a reset or the final frame.
    ///
    /// Implies that the sender might benefit from stream-level flow control updates, and we might
    /// need to issue connection-level flow control updates due to flow control budget use by this
    /// stream in the future, even if it's been stopped.
    pub(super) fn final_offset_unknown(&self) -> bool {
        matches!(self.state, RecvState::Recv { size: None })
    }

    /// Whether stream-level flow control updates should be sent for this stream
    pub(super) fn can_send_flow_control(&self) -> bool {
        // Stream-level flow control is redundant if the sender has already sent the whole stream,
        // and moot if we no longer want data on this stream.
        self.final_offset_unknown() && !self.stopped
    }

    /// Whether data is still being accepted from the peer
    pub(super) fn is_receiving(&self) -> bool {
        matches!(self.state, RecvState::Recv { .. })
    }

    fn final_offset(&self) -> Option<u64> {
        match self.state {
            RecvState::Recv { size } => size,
            RecvState::ResetRecvd { size, .. } => Some(size),
        }
    }

    /// Returns `false` iff the reset was redundant
    pub(super) fn reset(
        &mut self,
        error_code: VarInt,
        final_offset: VarInt,
        received: u64,
        max_data: u64,
    ) -> Result<bool, TransportError> {
        // Validate final_offset
        if let Some(offset) = self.final_offset() {
            if offset != final_offset.into_inner() {
                return Err(TransportError::FINAL_SIZE_ERROR("inconsistent value"));
            }
        } else if self.end > u64::from(final_offset) {
            return Err(TransportError::FINAL_SIZE_ERROR(
                "lower than high water mark",
            ));
        }
        self.credit_consumed_by(final_offset.into(), received, max_data)?;

        if matches!(self.state, RecvState::ResetRecvd { .. }) {
            return Ok(false);
        }
        self.state = RecvState::ResetRecvd {
            size: final_offset.into(),
            error_code,
        };
        // Nuke buffers so that future reads fail immediately, which ensures future reads don't
        // issue flow control credit redundant to that already issued. We could instead special-case
        // reset streams during read, but it's unclear if there's any benefit to retaining data for
        // reset streams.
        self.assembler.clear();
        self.loan.release();
        self.earned.stop_pacing();
        Ok(true)
    }

    pub(super) fn reset_code(&self) -> Option<VarInt> {
        match self.state {
            RecvState::ResetRecvd { error_code, .. } => Some(error_code),
            _ => None,
        }
    }

    /// Compute the amount of flow control credit consumed, or return an error if more was consumed
    /// than issued
    fn credit_consumed_by(
        &self,
        offset: u64,
        received: u64,
        max_data: u64,
    ) -> Result<u64, TransportError> {
        let prev_end = self.end;
        let new_bytes = offset.saturating_sub(prev_end);
        if offset > self.sent_max_stream_data || received + new_bytes > max_data {
            debug!(
                received,
                new_bytes,
                max_data,
                offset,
                stream_max_data = self.sent_max_stream_data,
                "flow control error"
            );
            return Err(TransportError::FLOW_CONTROL_ERROR(""));
        }

        Ok(new_bytes)
    }
}

/// Chunks returned from [`RecvStream::read()`][crate::RecvStream::read].
///
/// ### Note: Finalization Needed
/// Bytes read from the stream are not released from the congestion window until
/// either [`Self::finalize()`] is called, or this type is dropped.
///
/// It is recommended that you call [`Self::finalize()`] because it returns a flag
/// telling you whether reading from the stream has resulted in the need to transmit a packet.
///
/// If this type is leaked, the stream will remain blocked on the remote peer until
/// another read from the stream is done.
pub struct Chunks<'a> {
    id: StreamId,
    ordered: bool,
    streams: &'a mut StreamsState,
    pending: &'a mut Retransmits,
    state: ChunksState,
    read: u64,
    covered: u64,
}

impl<'a> Chunks<'a> {
    pub(super) fn new(
        id: StreamId,
        ordered: bool,
        streams: &'a mut StreamsState,
        pending: &'a mut Retransmits,
    ) -> Result<Self, ReadableError> {
        streams.materialize_remote(id);
        let initial = streams.initial_recv_max_data(id);
        let mut entry = match streams.recv.entry(id) {
            Entry::Occupied(entry) => entry,
            Entry::Vacant(_) => return Err(ReadableError::ClosedStream),
        };

        let recv = get_or_insert_recv(initial)(entry.get_mut());
        if recv.stopped {
            return Err(ReadableError::ClosedStream);
        }
        recv.assembler.ensure_ordering(ordered)?;

        let recv = entry.remove().unwrap().into_inner(); // this can't fail due to the previous get_or_insert_with
        let covered = recv.covered();
        Ok(Self {
            id,
            ordered,
            streams,
            pending,
            state: ChunksState::Readable(recv),
            read: 0,
            covered,
        })
    }

    /// Next
    ///
    /// Should call finalize() when done calling this.
    pub fn next(&mut self, max_length: usize) -> Result<Option<Chunk>, ReadError> {
        let rs = match self.state {
            ChunksState::Readable(ref mut rs) => rs,
            ChunksState::Reset(error_code) => {
                return Err(ReadError::Reset(error_code));
            }
            ChunksState::Finished => {
                return Ok(None);
            }
            ChunksState::Finalized => panic!("must not call next() after finalize()"),
        };

        if let Some(chunk) = rs.assembler.read(max_length, self.ordered) {
            self.read += chunk.bytes.len() as u64;
            return Ok(Some(chunk));
        }

        match rs.state {
            RecvState::ResetRecvd { error_code, .. } => {
                debug_assert_eq!(self.read, 0, "reset streams have empty buffers");
                let state = mem::replace(&mut self.state, ChunksState::Reset(error_code));
                // At this point if we have `rs` self.state must be `ChunksState::Readable`
                let recv = match state {
                    ChunksState::Readable(recv) => StreamRecv::Open(recv),
                    _ => unreachable!("state must be ChunkState::Readable"),
                };
                self.streams.stream_recv_freed(self.id, recv);
                Err(ReadError::Reset(error_code))
            }
            RecvState::Recv { size } => {
                if size == Some(rs.end) && rs.assembler.bytes_read() == rs.end {
                    self.streams.bequeath_window(self.id, rs);
                    let state = mem::replace(&mut self.state, ChunksState::Finished);
                    // At this point if we have `rs` self.state must be `ChunksState::Readable`
                    let recv = match state {
                        ChunksState::Readable(recv) => StreamRecv::Open(recv),
                        _ => unreachable!("state must be ChunkState::Readable"),
                    };
                    self.streams.stream_recv_freed(self.id, recv);
                    Ok(None)
                } else {
                    if rs.earned.ran_dry() && self.id.dir() == Dir::Bi {
                        if let Some(lender) = &self.streams.lender {
                            lender.changed(0);
                        }
                    }
                    (rs.earned).holds(rs.assembler.bytes_read(), rs.end, None);
                    // We don't need a distinct `ChunksState` variant for a blocked stream because
                    // retrying a read harmlessly re-traces our steps back to returning
                    // `Err(Blocked)` again. The buffers can't refill and the stream's own state
                    // can't change so long as this `Chunks` exists.
                    Err(ReadError::Blocked)
                }
            }
        }
    }

    /// Mark the read data as consumed from the stream.
    ///
    /// The number of read bytes will be released from the congestion window,
    /// allowing the remote peer to send more data if it was previously blocked.
    ///
    /// If [`ShouldTransmit::should_transmit()`] returns `true`,
    /// a packet needs to be sent to the peer informing them that the stream is unblocked.
    /// This means that you should call [`Connection::poll_transmit()`][crate::Connection::poll_transmit]
    /// and send the returned packet as soon as is reasonable, to unblock the remote peer.
    pub fn finalize(mut self) -> ShouldTransmit {
        self.finalize_inner()
    }

    fn finalize_inner(&mut self) -> ShouldTransmit {
        let state = mem::replace(&mut self.state, ChunksState::Finalized);
        if let ChunksState::Finalized = state {
            // Noop on repeated calls
            return ShouldTransmit(false);
        }

        // We issue additional stream ID credit after the application is notified that a previously
        // open stream has finished or been reset and we've therefore disposed of its state, as
        // recorded by `stream_freed` calls in `next`.
        let mut should_transmit = self.streams.queue_max_stream_id(self.pending);

        if let Some(lender) = self.streams.lender.as_ref().filter(|_| self.read > 0) {
            lender.changed(self.read);
        }
        let mut covered = 0;
        // If the stream hasn't finished, we may need to issue stream-level flow control credit
        if let ChunksState::Readable(mut rs) = state {
            let (announce, raised) = match self.streams.lender.is_some() {
                true => self.streams.lend_window(&mut rs, self.id, self.read),
                false => {
                    let (_, due) = rs.max_stream_data(self.streams.stream_receive_window);
                    let due =
                        due.0 && rs.assembler.bytes_read() >= self.streams.raised_credit_after;
                    // XRAY-PATCH: auto-tune the window the update announces.
                    (due, due && self.streams.tune_stream_window(&mut rs))
                }
            };
            if announce {
                self.pending.max_stream_data.insert(self.id);
            }
            self.pending.max_data |= raised;
            should_transmit |= announce | raised;
            rs.settle();
            if let Some(lender) = &self.streams.lender {
                rs.weigh(lender);
            }
            covered = rs.covered();
            // Return the stream to storage for future use
            self.streams
                .recv
                .insert(self.id, Some(StreamRecv::Open(rs)));
        }

        // Issue connection-level flow control credit for any data we read regardless of state
        let credits = self.read + covered - self.covered + self.streams.cover_waiting();
        let max_data = self.streams.add_read_credits(credits);
        if max_data.0 {
            // XRAY-PATCH: auto-tune the connection window too.
            self.streams.tune_receive_window();
        }
        self.pending.max_data |= max_data.0;
        should_transmit |= max_data.0;
        ShouldTransmit(should_transmit)
    }
}

impl Drop for Chunks<'_> {
    fn drop(&mut self) {
        let _ = self.finalize_inner();
    }
}

/// XRAY-PATCH: quic-go's receive window auto-tuning (`maybeAdjustWindowSize`),
/// run whenever a window update is due: once more than half the window was
/// read in an epoch, the window doubles (up to `max`) if that took less than
/// 4 RTTs times the fraction read, and a new epoch starts.
#[derive(Debug, Default)]
pub(super) struct WindowTuning {
    epoch_start: Option<Instant>,
    epoch_offset: u64,
}

impl WindowTuning {
    /// The new window for `read` bytes read so far.
    pub(super) fn tune(
        &mut self,
        read: u64,
        window: u64,
        max: u64,
        now: Instant,
        rtt: Duration,
    ) -> u64 {
        let Some(start) = self.epoch_start else {
            self.restart(now, read);
            return window;
        };
        let in_epoch = read - self.epoch_offset;
        if in_epoch <= window / 2 {
            return window;
        }
        let fraction = in_epoch as f64 / window as f64;
        // Reads and window updates wait on timers too: a loopback RTT far
        // below their granularity would never let the window grow.
        let rtt = rtt.max(TIMER_GRANULARITY);
        let grown = if now.saturating_duration_since(start) < rtt.mul_f64(4.0 * fraction) {
            window.saturating_mul(2).min(max).max(window)
        } else {
            window
        };
        self.restart(now, read);
        grown
    }

    pub(super) fn restart(&mut self, now: Instant, read: u64) {
        self.epoch_start = Some(now);
        self.epoch_offset = read;
    }
}

enum ChunksState {
    Readable(Box<Recv>),
    Reset(VarInt),
    Finished,
    Finalized,
}

/// Errors triggered when reading from a recv stream
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReadError {
    /// No more data is currently available on this stream.
    ///
    /// If more data on this stream is received from the peer, an `Event::StreamReadable` will be
    /// generated for this stream, indicating that retrying the read might succeed.
    #[error("blocked")]
    Blocked,
    /// The peer abandoned transmitting data on this stream.
    ///
    /// Carries an application-defined error code.
    #[error("reset by peer: code {0}")]
    Reset(VarInt),
}

/// Errors triggered when opening a recv stream for reading
#[derive(Debug, Error, Clone, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ReadableError {
    /// The stream has not been opened or was already stopped, finished, or reset
    #[error("closed stream")]
    ClosedStream,
    /// Attempted an ordered read following an unordered read
    ///
    /// Performing an unordered read allows discontinuities to arise in the receive buffer of a
    /// stream which cannot be recovered, making further ordered reads impossible.
    #[error("ordered read after unordered read")]
    IllegalOrderedRead,
}

impl From<IllegalOrderedRead> for ReadableError {
    fn from(_: IllegalOrderedRead) -> Self {
        Self::IllegalOrderedRead
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum RecvState {
    Recv { size: Option<u64> },
    ResetRecvd { size: u64, error_code: VarInt },
}

impl Default for RecvState {
    fn default() -> Self {
        Self::Recv { size: None }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use crate::{Dir, Side};

    use super::*;

    #[test]
    fn reordered_frames_while_stopped() {
        const INITIAL_BYTES: u64 = 3;
        const INITIAL_OFFSET: u64 = 3;
        const RECV_WINDOW: u64 = 8;
        let mut s = Recv::new(RECV_WINDOW);
        let mut data_recvd = 0;
        // Receive bytes 3..6
        let (new_bytes, is_closed) = s
            .ingest(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset: INITIAL_OFFSET,
                    fin: false,
                    data: Bytes::from_static(&[0; INITIAL_BYTES as usize]),
                },
                123,
                data_recvd,
                data_recvd + 1024,
                false,
            )
            .unwrap();
        data_recvd += new_bytes;
        assert_eq!(new_bytes, INITIAL_OFFSET + INITIAL_BYTES);
        assert!(!is_closed);

        let (credits, transmit) = s.stop().unwrap();
        assert!(transmit.should_transmit());
        assert_eq!(
            credits,
            INITIAL_OFFSET + INITIAL_BYTES,
            "full connection flow control credit is issued by stop"
        );

        let (max_stream_data, transmit) = s.max_stream_data(RECV_WINDOW);
        assert!(!transmit.should_transmit());
        assert_eq!(
            max_stream_data, RECV_WINDOW,
            "stream flow control credit isn't issued by stop"
        );

        // Receive byte 7
        let (new_bytes, is_closed) = s
            .ingest(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset: RECV_WINDOW - 1,
                    fin: false,
                    data: Bytes::from_static(&[0; 1]),
                },
                123,
                data_recvd,
                data_recvd + 1024,
                false,
            )
            .unwrap();
        data_recvd += new_bytes;
        assert_eq!(new_bytes, RECV_WINDOW - (INITIAL_OFFSET + INITIAL_BYTES));
        assert!(!is_closed);

        let (max_stream_data, transmit) = s.max_stream_data(RECV_WINDOW);
        assert!(!transmit.should_transmit());
        assert_eq!(
            max_stream_data, RECV_WINDOW,
            "stream flow control credit isn't issued after stop"
        );

        // Receive bytes 0..3
        let (new_bytes, is_closed) = s
            .ingest(
                frame::Stream {
                    id: StreamId::new(Side::Client, Dir::Uni, 0),
                    offset: 0,
                    fin: false,
                    data: Bytes::from_static(&[0; INITIAL_OFFSET as usize]),
                },
                123,
                data_recvd,
                data_recvd + 1024,
                false,
            )
            .unwrap();
        assert_eq!(
            new_bytes, 0,
            "reordered frames don't issue connection-level flow control for stopped streams"
        );
        assert!(!is_closed);

        let (max_stream_data, transmit) = s.max_stream_data(RECV_WINDOW);
        assert!(!transmit.should_transmit());
        assert_eq!(
            max_stream_data, RECV_WINDOW,
            "stream flow control credit isn't issued after stop"
        );
    }
}
