//! XRAY-PATCH 52: packets a path reorders are not lost packets.
//!
//! RFC 9002 declares a packet lost once one sent 3 later is acknowledged. A
//! path that reorders by more (Wi-Fi, LTE) turns that into a stream of false
//! losses. An acknowledgment that comes after the declaration proves one:
//! from then on only the time threshold (9/8 RTT) declares losses, until no
//! reordering has been seen for [`HOLD`] (RACK, RFC 8985 section 3.3, drops
//! TCP's DupThresh the same way).

use std::collections::BTreeMap;
use std::ops::RangeInclusive;

use crate::{Duration, Instant};

/// How long the packet threshold stays off after the last reordering seen.
const HOLD: Duration = Duration::from_secs(10);
/// How long a packet declared lost is remembered...
const MEMORY: Duration = Duration::from_secs(2);
/// ...and how many are, the latest ones. Forgotten ones only go uncounted.
const MAX_LOST: usize = 1024;

/// What the peer can do with it: acknowledge late what was declared lost.
/// Each packet counts once, the memory is bounded, and all it gains is the
/// time threshold alone, which holds for it as before.
#[derive(Default)]
pub(super) struct Reordering {
    /// When packets were declared lost, by packet number
    lost: BTreeMap<u64, Instant>,
    /// When reordering past the packet threshold was last seen
    seen: Option<Instant>,
}

impl Reordering {
    /// Whether packets are declared lost by the time threshold only
    pub(super) fn tolerated(&self, now: Instant) -> bool {
        self.seen
            .is_some_and(|at| now.saturating_duration_since(at) < HOLD)
    }

    /// `packet` arrived although one at least `threshold` later was
    /// acknowledged before it (`largest_acked`)
    pub(super) fn on_acked(
        &mut self,
        now: Instant,
        packet: u64,
        largest_acked: u64,
        threshold: u64,
    ) {
        if largest_acked >= packet.saturating_add(threshold) {
            self.seen = Some(now);
        }
    }

    pub(super) fn on_lost(&mut self, now: Instant, packet: u64) {
        self.forget(now);
        if self.lost.len() == MAX_LOST {
            self.lost.pop_first();
        }
        self.lost.insert(packet, now);
    }

    /// Takes the packets declared lost that `acked` (an ACK's ranges,
    /// descending) acknowledges after all; returns how many
    pub(super) fn on_late_acks(
        &mut self,
        now: Instant,
        acked: impl Iterator<Item = RangeInclusive<u64>>,
        largest_acked: u64,
        threshold: u64,
    ) -> u64 {
        self.forget(now);
        // Both descend, and nearly always nothing is found: one pass over both, no search for
        // each range.
        let mut lost = self.lost.keys().rev().copied().peekable();
        let mut found = Vec::new();
        for range in acked {
            while lost.next_if(|packet| packet > range.end()).is_some() {}
            match lost.peek() {
                Some(packet) if packet >= range.start() => found.push(range),
                Some(_) => {}
                None => break,
            }
        }
        let mut late = 0;
        for range in found {
            while let Some((&packet, _)) = self.lost.range(range.clone()).next() {
                self.lost.remove(&packet);
                self.on_acked(now, packet, largest_acked, threshold);
                late += 1;
            }
        }
        late
    }

    /// Losses are declared in packet number order: the first is the oldest
    fn forget(&mut self, now: Instant) {
        while let Some(entry) = self.lost.first_entry() {
            if now.saturating_duration_since(*entry.get()) < MEMORY {
                break;
            }
            entry.remove();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::iter::once;

    #[test]
    fn a_late_ack_of_a_lost_packet_is_reordering_once() {
        let now = Instant::now();
        let mut r = Reordering::default();
        r.on_lost(now, 5);
        r.on_lost(now, 6);
        assert!(!r.tolerated(now));
        assert_eq!(r.on_late_acks(now, [8..=9, 0..=4].into_iter(), 9, 3), 0);
        assert!(!r.tolerated(now));
        assert_eq!(r.on_late_acks(now, once(5..=5), 9, 3), 1);
        assert!(r.tolerated(now));
        // The same ACK again changes nothing, nor does it extend the hold.
        let later = now + HOLD - Duration::from_millis(1);
        assert!(r.tolerated(later));
        assert_eq!(r.on_late_acks(later, once(5..=5), 9, 3), 0);
        assert!(!r.tolerated(now + HOLD));
    }

    #[test]
    fn a_late_ack_within_the_threshold_is_counted_but_no_reordering() {
        let now = Instant::now();
        let mut r = Reordering::default();
        r.on_lost(now, 5);
        assert_eq!(r.on_late_acks(now, once(5..=5), 7, 3), 1);
        assert!(!r.tolerated(now));
        r.on_acked(now, 5, 7, 3);
        assert!(!r.tolerated(now));
        r.on_acked(now, 5, 8, 3);
        assert!(r.tolerated(now));
    }

    /// Every lost packet an ACK names is found, whatever the ranges.
    #[test]
    fn late_acks_are_found_among_many_ranges() {
        use rand::{RngExt, SeedableRng, rngs::StdRng};
        let now = Instant::now();
        let mut rng = StdRng::seed_from_u64(1);
        for _ in 0..500 {
            let mut r = Reordering::default();
            let mut lost: Vec<u64> = (0..200).filter(|_| rng.random_range(0..4) == 0).collect();
            lost.iter().for_each(|&packet| r.on_lost(now, packet));
            let (mut ranges, mut end) = (Vec::new(), rng.random_range(100..260u64));
            loop {
                let start = end.saturating_sub(rng.random_range(0..12));
                ranges.push(start..=end);
                match start.checked_sub(rng.random_range(2..12)) {
                    Some(next) => end = next,
                    None => break,
                }
            }
            let before = lost.len();
            let count = r.on_late_acks(now, ranges.iter().cloned(), 300, 3);
            lost.retain(|packet| !ranges.iter().any(|range| range.contains(packet)));
            assert_eq!(count, (before - lost.len()) as u64);
            assert!(r.lost.keys().eq(&lost));
        }
    }

    #[test]
    fn the_memory_is_bounded_in_count_and_time() {
        let now = Instant::now();
        let mut r = Reordering::default();
        for packet in 0..10 * MAX_LOST as u64 {
            r.on_lost(now, packet);
        }
        assert_eq!(r.lost.len(), MAX_LOST);
        let last = 10 * MAX_LOST as u64 - 1;
        // The oldest are forgotten.
        assert_eq!(r.on_late_acks(now, once(0..=9), last, 3), 0);
        assert!(!r.tolerated(now));
        let all = || once(0..=last);
        assert_eq!(r.on_late_acks(now + MEMORY, all(), last, 3), 0);
        assert!(r.lost.is_empty() && !r.tolerated(now + MEMORY));
    }
}
