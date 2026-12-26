use std::{mem, ops::Range};

use crate::{ConnectionId, ResetToken, frame::NewConnectionId};

/// DataType stored in CidQueue buffer
type CidData = (ConnectionId, Option<ResetToken>);

/// The connection IDs a peer gave us to call it by
///
/// The IDs not used yet are a window over their sequence numbers, which may contain gaps due to
/// packet loss or reordering.
#[derive(Debug)]
pub(crate) struct CidQueue {
    /// Ring buffer indexed by the sequence number, of which the first `limit`
    /// entries are used
    unused: [Option<CidData>; Self::MAX_LEN],
    /// The connection IDs kept: our `active_connection_id_limit`
    /// (XRAY-PATCH §22: `LEN`, or a Firefox client's 8)
    limit: usize,
    /// Every sequence number below this one was used or retired
    unused_from: u64,
    active: (u64, CidData),
    /// The ID of the probes sent from another address (XRAY-PATCH §61)
    probe: Option<(u64, CidData)>,
}

impl CidQueue {
    pub(crate) fn new(cid: ConnectionId) -> Self {
        Self::with_limit(cid, Self::LEN)
    }

    /// A queue keeping up to `limit` (at most [`Self::MAX_LEN`]) IDs
    pub(crate) fn with_limit(cid: ConnectionId, limit: usize) -> Self {
        Self {
            unused: [None; Self::MAX_LEN],
            limit: limit.clamp(2, Self::MAX_LEN),
            unused_from: 1,
            active: (0, (cid, None)),
            probe: None,
        }
    }

    /// Handle a `NEW_CONNECTION_ID` frame
    ///
    /// Returns a non-empty range of retired sequence numbers and the reset token of the new active
    /// CID iff the active CID was retired.
    pub(crate) fn insert(
        &mut self,
        cid: NewConnectionId,
    ) -> Result<Option<(Range<u64>, ResetToken)>, InsertError> {
        let in_use =
            cid.sequence == self.active.0 || self.probe.is_some_and(|(seq, _)| seq == cid.sequence);
        if !in_use && cid.sequence < self.unused_from {
            return Err(InsertError::Retired);
        }

        let active_is_retired = self.active.0 < cid.retire_prior_to;
        let unused_from = self.unused_from.max(cid.retire_prior_to);
        let room = self.limit as u64 - u64::from(!active_is_retired);
        if !in_use && cid.sequence - unused_from >= room {
            return Err(InsertError::ExceedsLimit);
        }

        // Discard retired CIDs, if any
        for seq in self.unused_from..unused_from.min(self.unused_from + self.limit as u64) {
            self.unused[(seq % self.limit as u64) as usize] = None;
        }
        self.unused_from = unused_from;

        // Record the new CID
        if !in_use {
            let index = (cid.sequence % self.limit as u64) as usize;
            self.unused[index] = Some((cid.id, Some(cid.reset_token)));
        }

        if !active_is_retired {
            return Ok(None);
        }

        // The active CID was retired. Find the first known CID with sequence number of at least
        // retire_prior_to, and inform the caller that all prior CIDs have been retired, and of
        // the new CID's reset token.
        let next = self
            .take_unused()
            .or(self.probe)
            .expect("it is impossible to retire a CID without supplying a new one");
        let (token, retired) = self.switch_to(next);
        // We don't immediately retire CIDs that are `limit` or more past the old active one. These
        // are CIDs that we haven't yet received from a
        // NEW_CONNECTION_ID frame, since having previously received them would violate the
        // connection ID limit we specified based on the limit. If we do receive a such a frame
        // in the future, e.g. due to reordering, we'll retire it then. This ensures we can't be
        // made to buffer an arbitrarily large number of RETIRE_CONNECTION_ID frames.
        let end = retired.end.min(retired.start + self.limit as u64);
        Ok(Some((retired.start..end, token)))
    }

    /// Switch to next active CID if possible, return
    /// 1) the corresponding ResetToken and 2) a non-empty range preceding it to retire
    pub(crate) fn next(&mut self) -> Option<(ResetToken, Range<u64>)> {
        let next = self.take_unused().or(self.probe)?;
        Some(self.switch_to(next))
    }

    /// Take a CID that was never used for the probes from another address, return whether there is one
    pub(crate) fn start_probe(&mut self) -> bool {
        debug_assert!(self.probe.is_none());
        self.probe = self.take_unused();
        self.probe.is_some()
    }

    /// Give up the CID of the probes, return its sequence number to retire
    pub(crate) fn drop_probe(&mut self) -> Option<u64> {
        self.probe.take().map(|(seq, _)| seq)
    }

    /// Like [`Self::next`], for the address the probes came from
    pub(crate) fn switch_to_probe(&mut self) -> Option<(ResetToken, Range<u64>)> {
        let next = self.probe.or_else(|| self.take_unused())?;
        Some(self.switch_to(next))
    }

    fn switch_to(&mut self, next: (u64, CidData)) -> (ResetToken, Range<u64>) {
        self.probe = None;
        let previous = mem::replace(&mut self.active, next).0;
        let token = next.1.1.expect("non-initial CID missing reset token");
        (token, previous..next.0)
    }

    fn take_unused(&mut self) -> Option<(u64, CidData)> {
        let (seq, _) = self.iter_unused().next()?;
        self.unused_from = seq + 1;
        let cid = self.unused[(seq % self.limit as u64) as usize].take()?;
        Some((seq, cid))
    }

    fn iter_unused(&self) -> impl Iterator<Item = (u64, CidData)> + '_ {
        (self.unused_from..self.unused_from + self.limit as u64).filter_map(move |seq| {
            self.unused[(seq % self.limit as u64) as usize].map(|cid_data| (seq, cid_data))
        })
    }

    pub(crate) fn has_unused(&self) -> bool {
        self.iter_unused().next().is_some()
    }

    /// Replace the initial CID
    pub(crate) fn update_initial_cid(&mut self, cid: ConnectionId) {
        debug_assert_eq!(self.active.0, 0);
        self.active = (0, (cid, None));
    }

    /// Return active remote CID itself
    pub(crate) fn active(&self) -> ConnectionId {
        self.active.1.0
    }

    /// Return the CID of the probes from another address
    pub(crate) fn probe(&self) -> Option<ConnectionId> {
        self.probe.map(|(_, (cid, _))| cid)
    }

    /// Return the sequence number of active remote CID
    pub(crate) fn active_seq(&self) -> u64 {
        self.active.0
    }

    pub(crate) const LEN: usize = 5;
    /// The largest `limit`
    pub(crate) const MAX_LEN: usize = 8;
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub(crate) enum InsertError {
    /// CID was already retired
    Retired,
    /// Sequence number violates the leading edge of the window
    ExceedsLimit,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(sequence: u64, retire_prior_to: u64) -> NewConnectionId {
        NewConnectionId {
            sequence,
            id: ConnectionId::new(&[0xAB; 8]),
            reset_token: ResetToken::from([0xCD; crate::RESET_TOKEN_SIZE]),
            retire_prior_to,
        }
    }

    fn initial_cid() -> ConnectionId {
        ConnectionId::new(&[0xFF; 8])
    }

    #[test]
    fn next_dense() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert!(q.next().is_none());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in 1..CidQueue::LEN as u64 {
            let (_, retire) = q.next().unwrap();
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire.end - retire.start, 1);
        }
        assert!(q.next().is_none());
    }
    #[test]
    fn next_sparse() {
        let mut q = CidQueue::new(initial_cid());
        let seqs = (1..CidQueue::LEN as u64).filter(|x| x % 2 == 0);
        for i in seqs.clone() {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in seqs {
            let (_, retire) = q.next().unwrap();
            dbg!(&retire);
            assert_eq!(q.active_seq(), i);
            assert_eq!(retire, (q.active_seq().saturating_sub(2))..q.active_seq());
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn wrap() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        for _ in 1..(CidQueue::LEN as u64 - 1) {
            q.next().unwrap();
        }
        for i in CidQueue::LEN as u64..(CidQueue::LEN as u64 + 3) {
            q.insert(cid(i, 0)).unwrap();
        }
        for i in (CidQueue::LEN as u64 - 1)..(CidQueue::LEN as u64 + 3) {
            q.next().unwrap();
            assert_eq!(q.active_seq(), i);
        }
        assert!(q.next().is_none());
    }

    #[test]
    fn retire_dense() {
        let mut q = CidQueue::new(initial_cid());

        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        assert_eq!(q.active_seq(), 0);

        assert_eq!(q.insert(cid(4, 2)).unwrap().unwrap().0, 0..2);
        assert_eq!(q.active_seq(), 2);
        assert_eq!(q.insert(cid(4, 2)), Ok(None));

        for i in 2..(CidQueue::LEN as u64 - 1) {
            let _ = q.next().unwrap();
            assert_eq!(q.active_seq(), i + 1);
            assert_eq!(q.insert(cid(i + 1, i + 1)), Ok(None));
        }

        assert!(q.next().is_none());
    }

    #[test]
    fn retire_sparse() {
        // Retiring CID 0 when CID 1 is not known should retire CID 1 as we move to CID 2
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).unwrap();
        assert_eq!(q.insert(cid(3, 1)).unwrap().unwrap().0, 0..2,);
        assert_eq!(q.active_seq(), 2);
    }

    #[test]
    fn retire_many() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(2, 0)).unwrap();
        assert_eq!(
            q.insert(cid(1_000_000, 1_000_000)).unwrap().unwrap().0,
            0..CidQueue::LEN as u64,
        );
        assert_eq!(q.active_seq(), 1_000_000);
    }

    #[test]
    fn insert_limit() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(q.insert(cid(CidQueue::LEN as u64 - 1, 0)), Ok(None));
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn insert_duplicate() {
        let mut q = CidQueue::new(initial_cid());
        q.insert(cid(0, 0)).unwrap();
        q.insert(cid(0, 0)).unwrap();
    }

    #[test]
    fn insert_retired() {
        let mut q = CidQueue::new(initial_cid());
        assert_eq!(
            q.insert(cid(0, 0)),
            Ok(None),
            "reinserting active CID succeeds"
        );
        assert!(q.next().is_none(), "active CID isn't requeued");
        q.insert(cid(1, 0)).unwrap();
        q.next().unwrap();
        assert_eq!(
            q.insert(cid(0, 0)),
            Err(InsertError::Retired),
            "previous active CID is already retired"
        );
    }

    #[test]
    fn retire_then_insert_next() {
        let mut q = CidQueue::new(initial_cid());
        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        q.next().unwrap();
        q.insert(cid(CidQueue::LEN as u64, 0)).unwrap();
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64 + 1, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }

    #[test]
    fn always_valid() {
        let mut q = CidQueue::new(initial_cid());
        assert!(q.next().is_none());
        assert_eq!(q.active(), initial_cid());
        assert_eq!(q.active_seq(), 0);
    }

    /// XRAY-PATCH §22: a Firefox client keeps the 8 IDs it allows.
    #[test]
    fn a_firefox_queue_keeps_eight_ids() {
        let mut q = CidQueue::with_limit(initial_cid(), 8);
        for i in 1..8 {
            q.insert(cid(i, 0)).unwrap();
        }
        assert_eq!(q.insert(cid(8, 0)), Err(InsertError::ExceedsLimit));
        for i in 1..8 {
            assert_eq!(q.next().unwrap().1, (i - 1)..i);
        }
        assert!(q.next().is_none());
        q.insert(cid(14, 0)).unwrap();
        assert_eq!(q.insert(cid(15, 0)), Err(InsertError::ExceedsLimit));
        // The default stays quinn's.
        let mut q = CidQueue::new(initial_cid());
        for i in 1..CidQueue::LEN as u64 {
            q.insert(cid(i, 0)).unwrap();
        }
        assert_eq!(
            q.insert(cid(CidQueue::LEN as u64, 0)),
            Err(InsertError::ExceedsLimit)
        );
    }
}
