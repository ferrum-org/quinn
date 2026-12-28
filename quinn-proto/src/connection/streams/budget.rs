use std::fmt::Debug;
use std::mem;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::{Duration, Instant, StreamId};

const START: u64 = 64 << 10;
const WINDOW_PART: u64 = 512;
const READ_WITHIN: Duration = Duration::from_secs(1);
const READ_WITHIN_RTTS: u32 = 4;
const FREELY: u64 = 1 << 20;
const WAITED_PART: u32 = 4;
const PACE: Duration = Duration::from_secs(1);
const PACES_AHEAD: u64 = 2;
const A_PAUSE: Duration = Duration::from_millis(100);
const TOLD_EVERY: u64 = 16 << 10;

/// XRAY-PATCH 47: a connection's use of the application's memory for what peers
/// send and it has not read ([`TransportConfig::receive_account`]).
///
/// [`TransportConfig::receive_account`]: crate::TransportConfig::receive_account
pub trait ReceiveAccount: Debug + Send + Sync {
    /// How far the window of a stream that has grown by `growth` may be grown in all.
    fn growth(&self, growth: u64) -> u64;
    /// Takes up to `most` bytes for the growth of a window.
    fn take_growth(&self, most: u64) -> u64;
    /// Takes up to `most` bytes for unread data.
    fn take_unread(&self, most: u64) -> u64;
    /// Gives `bytes` taken before back.
    fn give(&self, bytes: u64);
    /// XRAY-PATCH 66: the window to promise a stream whose reader, going by its
    /// pace, `wants` that much; it `had` the one this returned before, 0 at first,
    /// and wants 0 at its end. `None`: the window is the first one, or lent.
    fn promise(&self, had: u64, wants: u64) -> Option<u64> {
        let _ = (had, wants);
        None
    }
    /// XRAY-PATCH 66: `bytes` came or were taken, or with 0 a reader has begun to
    /// wait: [`Connection::unread`] tells something else now.
    ///
    /// [`Connection::unread`]: crate::Connection::unread
    fn changed(&self, bytes: u64) {
        let _ = bytes;
    }
    /// The memory of the unread data changed by `by`, whether taken before or promised
    /// by the transport parameters. Told in steps of 16 KiB, never too little, with the
    /// connection locked.
    fn holds(&self, by: i64) {
        let _ = by;
    }
    /// How long what a stream holds may stand before data nobody can read yet is left
    /// to the peer; `None` while all of it is taken. A connection that holds next to nothing
    /// must get `None`: of a zero patience its peer gets one packet at a time through
    /// and gives up.
    fn patience(&self) -> Option<Duration> {
        None
    }
}

/// XRAY-PATCH 66: what a connection holds unread ([`Connection::unread`]).
///
/// [`Connection::unread`]: crate::Connection::unread
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unread {
    /// All of it.
    pub bytes: u64,
    /// The streams whose readers leave some.
    pub streams: Vec<UnreadStream>,
    /// What the readers of bidirectional streams who wait for data have read of them so far,
    /// `None` if nobody waits.
    pub awaited_after: Option<u64>,
}

/// XRAY-PATCH 66: a stream whose reader leaves what there is ([`Connection::unread`]).
///
/// [`Connection::unread`]: crate::Connection::unread
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnreadStream {
    /// The stream.
    pub id: StreamId,
    /// Its unread bytes.
    pub held: u64,
    /// How much more its peer may send on it.
    pub may_come: u64,
    /// How long its reader has taken nothing.
    pub idle: Duration,
    /// How long it took nothing the time before, 100 ms or more.
    pub idle_before: Duration,
    /// How much it took in the last second.
    pub per_second: u64,
}

/// What a reader took lately.
#[derive(Debug, Default)]
struct Pace {
    since: Option<Instant>,
    read: u64,
    before: u64,
}

impl Pace {
    fn read(&mut self, read: u64, now: Instant) {
        let took = now.saturating_duration_since(*self.since.get_or_insert(now));
        if took >= PACE {
            self.before = if took < 2 * PACE { self.read } else { 0 };
            self.read = 0;
            self.since = Some(now);
        }
        self.read += read;
    }

    fn per_second(&self, now: Instant) -> u64 {
        let since = self.since.map(|since| now.saturating_duration_since(since));
        match since {
            Some(since) if since < 2 * PACE => self.read.max(self.before),
            _ => 0,
        }
    }
}

/// A window that follows the reader, promised by the account.
#[derive(Debug)]
struct Paced {
    account: Arc<dyn ReceiveAccount>,
    window: u64,
}

impl Drop for Paced {
    fn drop(&mut self) {
        self.account.promise(self.window, 0);
    }
}

/// The account of a connection and what each of its streams has without it.
#[derive(Debug, Clone)]
pub(super) struct Lender {
    account: Arc<dyn ReceiveAccount>,
    ledger: Arc<Ledger>,
    start: u64,
    patience: Option<Duration>,
}

impl Lender {
    /// XRAY-PATCH 66: see [`ReceiveAccount::changed`].
    pub(super) fn changed(&self, bytes: u64) {
        self.account.changed(bytes);
    }

    pub(super) fn new(account: Arc<dyn ReceiveAccount>, receive_window: u64) -> Self {
        let ledger = Arc::new(Ledger {
            account: account.clone(),
            held: AtomicU64::new(0),
            told: AtomicU64::new(0),
        });
        Self {
            account,
            ledger,
            start: Self::start(receive_window),
            patience: None,
        }
    }

    /// Asks the account for its patience, which matters to who holds more than before.
    pub(super) fn ask_patience(&mut self) {
        self.patience = self.account.patience();
    }

    pub(super) fn patience(&mut self) -> Option<Duration> {
        if self.patience.is_some() {
            self.ask_patience();
        }
        self.patience
    }

    pub(super) fn set_receive_window(&mut self, receive_window: u64) {
        self.start = Self::start(receive_window);
    }

    fn start(receive_window: u64) -> u64 {
        START.min(receive_window / WINDOW_PART)
    }
}

/// What had come of a stream, not all of it read, at a time.
#[derive(Debug, Clone, Copy)]
struct Standing {
    end: u64,
    at: Instant,
}

#[derive(Debug, Default)]
pub(super) struct Earned {
    first: u64,
    window: u64,
    read: u64,
    since: Option<Instant>,
    unread: Option<Standing>,
    has_earned: bool,
    last: Option<Instant>,
    pause: Duration,
    is_dry: bool,
    dry_since: Option<Instant>,
    waited: Duration,
    unread_since: Option<Instant>,
    idle_before: Duration,
    pace: Pace,
    paced: Option<Paced>,
}

impl Earned {
    pub(super) fn window(&self) -> u64 {
        self.window
    }

    /// The window the stream had before it was read: promised, so never borrowed.
    pub(super) fn first(&self) -> u64 {
        self.first
    }

    /// Goes on with `window`, `most` bytes past its own at the most; returns how
    /// far past.
    pub(super) fn inherit(&mut self, window: u64, most: u64) -> u64 {
        let growth = window.min(FREELY).saturating_sub(self.window).min(most);
        self.window += growth;
        self.has_earned |= growth > 0;
        growth
    }

    /// The reader has read all there was.
    pub(super) fn ran_dry(&mut self) -> bool {
        let was_dry = mem::replace(&mut self.is_dry, true);
        if self.window >= FREELY {
            self.dry_since.get_or_insert_with(Instant::now);
        }
        !was_dry
    }

    /// The socket gave the stream's next data at `at`.
    pub(super) fn arrived(&mut self, at: Option<Instant>) {
        if mem::take(&mut self.is_dry) || self.unread_since.is_none() {
            self.unread_since = at;
        }
        if let (Some(dry_since), Some(at)) = (self.dry_since.take(), at) {
            self.waited += at.saturating_duration_since(dry_since);
        }
    }

    /// The stream is read up to `read` and has data up to `end`. Its age goes on until
    /// all that had come by then is read: a peer that sends a few bytes of a missing
    /// piece now and then gains nothing.
    pub(super) fn holds(&mut self, read: u64, end: u64, at: Option<Instant>) {
        if self.unread.is_none_or(|unread| unread.end <= read) {
            self.unread = (end > read).then(|| Standing {
                end,
                at: at.unwrap_or_else(Instant::now),
            });
        }
    }

    pub(super) fn has_stood_since(&self, read: u64, then: Instant) -> bool {
        (self.unread).is_some_and(|unread| unread.end > read && unread.at <= then)
    }

    pub(super) fn is_dry(&self) -> bool {
        self.is_dry
    }

    /// XRAY-PATCH 66: since when the reader has left what there was, `None`
    /// while it waits for more.
    pub(super) fn unread_since(&self) -> Option<Instant> {
        self.unread_since.filter(|_| !self.is_dry)
    }

    pub(super) fn per_second(&self, now: Instant) -> u64 {
        self.pace.per_second(now)
    }

    /// XRAY-PATCH 66: see [`UnreadStream::idle_before`].
    pub(super) fn idle_before(&self) -> Duration {
        self.idle_before
    }

    /// XRAY-PATCH 66: the window that follows the reader.
    pub(super) fn paced(&self) -> Option<u64> {
        self.paced.as_ref().map(|paced| paced.window)
    }

    pub(super) fn is_paced(&self) -> bool {
        self.paced.is_some()
    }

    pub(super) fn stop_pacing(&mut self) {
        self.paced = None;
    }

    /// Whether the account has the window follow the reader, up to `most`.
    pub(super) fn follow_reader(&mut self, lender: &Lender, most: u64) -> bool {
        let wants = PACES_AHEAD * self.pace.read.max(self.pace.before);
        let had = self.paced().unwrap_or(0);
        let Some(window) = lender.account.promise(had, wants.clamp(1, most)) else {
            return false;
        };
        match &mut self.paced {
            Some(paced) => paced.window = window,
            None => {
                let account = lender.account.clone();
                self.paced = Some(Paced { account, window });
            }
        }
        true
    }

    pub(super) fn grow_past_gap(&mut self, window: u64) {
        self.window = self.window.max(window.saturating_mul(2)).max(FREELY);
        self.restart(Instant::now());
    }

    /// Counts `read` bytes of a stream that had `window`, and `first` at the start.
    pub(super) fn read(&mut self, read: u64, first: u64, window: u64, rtt: Duration) {
        let now = Instant::now();
        let since = *self.since.get_or_insert(now);
        if read > 0 {
            let since = self.unread_since.replace(now).unwrap_or(now);
            let idle = now.saturating_duration_since(since);
            if idle >= A_PAUSE {
                self.idle_before = idle;
            }
            self.pace.read(read, now);
            let last = self.last.replace(now).unwrap_or(now);
            if self.has_earned {
                self.pause = self.pause.max(now.saturating_duration_since(last));
            }
        }
        let took = now.saturating_duration_since(since);
        self.first = first;
        self.window = self.window.max(first);
        self.read += read;
        let within = READ_WITHIN.max(rtt * READ_WITHIN_RTTS);
        if took.saturating_sub(self.pause) >= within {
            self.window = self.window.min(window / 2).max(first);
        } else if self.read < window {
            return;
        } else if took < within {
            self.has_earned = true;
            if window < FREELY || self.waited * WAITED_PART >= took {
                self.window = self.window.max(window.saturating_mul(2));
            }
        }
        self.restart(now);
    }

    fn restart(&mut self, now: Instant) {
        self.since = Some(now);
        self.read = 0;
        self.pause = Duration::ZERO;
        self.waited = Duration::ZERO;
    }
}

/// The memory all streams of a connection hold, changed with the connection locked.
#[derive(Debug)]
struct Ledger {
    account: Arc<dyn ReceiveAccount>,
    held: AtomicU64,
    told: AtomicU64,
}

impl Ledger {
    fn change(&self, from: u64, to: u64) -> bool {
        let held = self.held.load(Relaxed) + to - from;
        self.held.store(held, Relaxed);
        let told = self.told.load(Relaxed);
        let grows = held > told;
        if grows || held + 2 * TOLD_EVERY < told {
            self.tell(held + TOLD_EVERY);
        }
        grows
    }

    fn tell(&self, held: u64) {
        let told = self.told.swap(held, Relaxed);
        self.account.holds(held as i64 - told as i64);
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        self.tell(0);
    }
}

#[derive(Debug)]
struct Memory {
    ledger: Arc<Ledger>,
    bytes: u64,
}

impl Memory {
    fn change(&mut self, bytes: u64) -> bool {
        let from = mem::replace(&mut self.bytes, bytes);
        from != bytes && self.ledger.change(from, bytes)
    }
}

/// What a stream has of its connection's account: the growth of its window past
/// the start, or its unread bytes past it, whichever is more.
#[derive(Debug, Default)]
pub(super) struct Loan {
    lender: Option<Lender>,
    counted: u64,
    growth: u64,
    memory: Option<Memory>,
}

impl Loan {
    /// The window the stream was lent, `None` without a budget.
    pub(super) fn window(&self) -> Option<u64> {
        self.lender
            .as_ref()
            .map(|lender| lender.start + self.growth)
    }

    /// The part of `held` unread bytes the account answers for.
    pub(super) fn covered(&self, held: u64) -> u64 {
        self.counted.min(self.past_start(held))
    }

    /// What the end of the stream gives back.
    pub(super) fn taken(&self) -> u64 {
        let memory = self.memory.as_ref().map_or(0, |memory| memory.bytes);
        self.counted.max(memory)
    }

    pub(super) fn hold(&mut self, lender: &Lender, held: u64) {
        let start = self.lender.as_ref().unwrap_or(lender).start;
        let need = held.saturating_sub(start);
        if need > self.counted {
            self.counted += lender.account.take_unread(need - self.counted);
            self.lender.get_or_insert_with(|| lender.clone());
        }
    }

    /// Whether the account was short of room for `held` unread bytes.
    pub(super) fn is_short(&self, held: u64) -> bool {
        self.counted < self.past_start(held)
    }

    /// Lends the stream up to `window`, no less than the peer was `promised`.
    pub(super) fn resize(&mut self, lender: &Lender, window: u64, promised: u64) {
        if window == 0 && self.growth == 0 {
            return;
        }
        let lender = self.lender.get_or_insert_with(|| lender.clone());
        let account = &lender.account;
        let most = window.saturating_sub(lender.start);
        let allowed = account.growth(self.growth).min(most);
        if allowed > self.growth {
            self.counted += account.take_growth(allowed.saturating_sub(self.counted));
            self.growth = allowed.min(self.counted);
        } else {
            let promised = promised.saturating_sub(lender.start);
            self.growth = self.growth.min(allowed.max(promised));
        }
    }

    /// The stream holds `bytes` of memory; whether that made the
    /// connection hold more than was told.
    pub(super) fn weigh(&mut self, lender: &Lender, bytes: u64) -> bool {
        let memory = self.memory.get_or_insert_with(|| Memory {
            ledger: lender.ledger.clone(),
            bytes: 0,
        });
        memory.change(bytes)
    }

    pub(super) fn settle(&mut self, held: u64) {
        let counted = self.counted.min(self.growth.max(self.past_start(held)));
        if let Some(lender) = self.lender.as_ref().filter(|_| counted < self.counted) {
            lender.account.give(self.counted - counted);
        }
        self.counted = counted;
    }

    /// The peer sends nothing past the `held` bytes any more.
    pub(super) fn close(&mut self, held: u64) {
        self.growth = 0;
        self.settle(held);
    }

    pub(super) fn release(&mut self) {
        self.close(0);
        if let Some(memory) = &mut self.memory {
            memory.change(0);
        }
    }

    fn past_start(&self, held: u64) -> u64 {
        match &self.lender {
            Some(lender) => held.saturating_sub(lender.start),
            None => 0,
        }
    }
}

impl Drop for Loan {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(10);
    const SMALL: u64 = 64 << 10;

    fn long_in_use(window: u64) -> Earned {
        Earned {
            window,
            since: Some(Instant::now() - LONG),
            pause: LONG,
            waited: LONG,
            ..Earned::default()
        }
    }

    #[test]
    fn a_window_is_judged_by_its_own_time_bytes_and_pauses() {
        let read_whole = |window| {
            let mut earned = long_in_use(window);
            earned.read(window, 0, window, Duration::ZERO);
            assert_eq!(earned.window(), window);
            earned
        };
        let mut earned = read_whole(SMALL);
        earned.read(SMALL / 2, 0, SMALL, Duration::ZERO);
        assert_eq!(earned.window(), SMALL);
        earned.since = Some(Instant::now() - 2 * READ_WITHIN);
        earned.read(1, 0, SMALL, Duration::ZERO);
        assert_eq!(earned.window(), SMALL / 2);

        let mut earned = read_whole(FREELY);
        earned.read(FREELY, 0, FREELY, Duration::ZERO);
        assert_eq!(earned.window(), FREELY);

        let mut earned = long_in_use(SMALL);
        earned.pause = Duration::ZERO;
        earned.grow_past_gap(SMALL);
        earned.read(1, 0, FREELY, Duration::ZERO);
        assert_eq!(earned.window(), FREELY);
    }
}
