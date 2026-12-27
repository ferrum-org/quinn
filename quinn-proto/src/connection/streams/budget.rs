use std::cmp::Reverse;
use std::fmt::Debug;
use std::mem;
use std::sync::Arc;

use crate::{Duration, Instant, StreamId};

const START: u64 = 64 << 10;
const WINDOW_PART: u64 = 512;
const READ_WITHIN: Duration = Duration::from_secs(1);
const READ_WITHIN_RTTS: u32 = 4;
const FREELY: u64 = 1 << 20;
const WAITED_PART: u32 = 4;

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
}

/// XRAY-PATCH 64: what a connection holds unread ([`Connection::unread`]).
///
/// [`Connection::unread`]: crate::Connection::unread
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unread {
    /// All of it.
    pub bytes: u64,
    /// The stream to stop first for room.
    pub first: Option<UnreadStream>,
}

/// XRAY-PATCH 64: a stream whose reader takes nothing. The least is the first to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnreadStream {
    /// How long until its reader has taken nothing for as long as was asked.
    pub due_in: Duration,
    /// Its unread bytes.
    pub held: Reverse<u64>,
    /// The stream.
    pub id: StreamId,
}

/// The account of a connection and what each of its streams has without it.
#[derive(Debug, Clone)]
pub(super) struct Lender {
    account: Arc<dyn ReceiveAccount>,
    start: u64,
}

impl Lender {
    pub(super) fn new(account: Arc<dyn ReceiveAccount>, receive_window: u64) -> Self {
        Self {
            account,
            start: Self::start(receive_window),
        }
    }

    pub(super) fn set_receive_window(&mut self, receive_window: u64) {
        self.start = Self::start(receive_window);
    }

    fn start(receive_window: u64) -> u64 {
        START.min(receive_window / WINDOW_PART)
    }
}

#[derive(Debug, Default)]
pub(super) struct Earned {
    first: u64,
    window: u64,
    read: u64,
    since: Option<Instant>,
    is_dry: bool,
    dry_since: Option<Instant>,
    waited: Duration,
    unread_since: Option<Instant>,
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
        growth
    }

    /// The reader has read all there was.
    pub(super) fn ran_dry(&mut self) {
        self.is_dry = true;
        if self.window >= FREELY {
            self.dry_since.get_or_insert_with(Instant::now);
        }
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

    pub(super) fn is_dry(&self) -> bool {
        self.is_dry
    }

    /// XRAY-PATCH 64: since when the reader has left what there was, `None`
    /// while it waits for more.
    pub(super) fn unread_since(&self) -> Option<Instant> {
        self.unread_since.filter(|_| !self.is_dry)
    }

    pub(super) fn grow_past_gap(&mut self, window: u64) {
        self.window = self.window.max(window.saturating_mul(2)).max(FREELY);
        self.restart(Instant::now());
    }

    /// Counts `read` bytes of a stream that had `window`, and `first` at the start.
    pub(super) fn read(&mut self, read: u64, first: u64, window: u64, rtt: Duration) {
        let now = Instant::now();
        let took = now.saturating_duration_since(*self.since.get_or_insert(now));
        if read > 0 {
            self.unread_since = Some(now);
        }
        self.first = first;
        self.window = self.window.max(first);
        self.read += read;
        if took >= READ_WITHIN.max(rtt * READ_WITHIN_RTTS) {
            self.window = self.window.min(window / 2).max(first);
        } else if self.read < window {
            return;
        } else if window < FREELY || self.waited * WAITED_PART >= took {
            self.window = self.window.max(window.saturating_mul(2));
        }
        self.restart(now);
    }

    fn restart(&mut self, now: Instant) {
        self.since = Some(now);
        self.read = 0;
        self.waited = Duration::ZERO;
    }
}

/// What a stream has of its connection's account: the growth of its window past
/// the start, or its unread bytes past it, whichever is more.
#[derive(Debug, Default)]
pub(super) struct Loan {
    lender: Option<Lender>,
    counted: u64,
    growth: u64,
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

    fn past_start(&self, held: u64) -> u64 {
        match &self.lender {
            Some(lender) => held.saturating_sub(lender.start),
            None => 0,
        }
    }
}

impl Drop for Loan {
    fn drop(&mut self) {
        self.close(0);
    }
}
