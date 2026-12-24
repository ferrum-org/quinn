use std::fmt::Debug;
use std::sync::Arc;

const START: u64 = 64 << 10;
const STREAMS: u64 = 128;

/// XRAY-PATCH 47: memory for what peers send and the application has not read,
/// shared by the connections given it ([`TransportConfig::receive_budget`]).
///
/// [`TransportConfig::receive_budget`]: crate::TransportConfig::receive_budget
pub trait ReceiveBudget: Debug + Send + Sync {
    /// The account of a new connection.
    fn account(&self) -> Arc<dyn ReceiveAccount>;
}

/// XRAY-PATCH 47: a connection's use of a [`ReceiveBudget`].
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

/// The account of a connection and what each of its streams has without it.
#[derive(Debug, Clone)]
pub(super) struct Lender {
    account: Arc<dyn ReceiveAccount>,
    start: u64,
}

impl Lender {
    pub(super) fn new(budget: &dyn ReceiveBudget, receive_window: u64) -> Self {
        Self {
            account: budget.account(),
            start: START.min(receive_window / STREAMS),
        }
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
        let need = held.saturating_sub(lender.start);
        if need > self.counted {
            self.counted += lender.account.take_unread(need - self.counted);
            self.lender.get_or_insert_with(|| lender.clone());
        }
    }

    /// Lends the stream up to `window`, no less than the peer was `promised`.
    pub(super) fn resize(&mut self, lender: &Lender, window: u64, promised: u64) {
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
        self.lender.get_or_insert_with(|| lender.clone());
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
