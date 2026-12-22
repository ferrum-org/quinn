use crate::{Duration, Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig, packet::SpaceId};
use std::cmp;
use tracing::trace;

/// Implements Datagram Packetization Layer Path Maximum Transmission Unit Discovery
///
/// See [`MtuDiscoveryConfig`] for details. XRAY-PATCH §18: like quic-go, one search per path; a
/// black hole starts another.
#[derive(Clone)]
pub(crate) struct MtuDiscovery {
    /// Detected MTU for the path
    current_mtu: u16,
    /// The state of the MTU discovery, if enabled
    state: Option<EnabledMtuDiscovery>,
    /// The state of the black hole detector
    black_hole_detector: BlackHoleDetector,
}

impl MtuDiscovery {
    pub(crate) fn new(
        initial_plpmtu: u16,
        min_mtu: u16,
        peer_max_udp_payload_size: Option<u16>,
        config: MtuDiscoveryConfig,
    ) -> Self {
        debug_assert!(
            initial_plpmtu >= min_mtu,
            "initial_max_udp_payload_size must be at least {min_mtu}"
        );

        let mut mtud = Self::with_state(
            initial_plpmtu,
            min_mtu,
            Some(EnabledMtuDiscovery::new(config)),
        );

        // We might be migrating an existing connection to a new path, in which case the transport
        // parameters have already been transmitted, and we already know the value of
        // `peer_max_udp_payload_size`
        if let Some(peer_max_udp_payload_size) = peer_max_udp_payload_size {
            mtud.on_peer_max_udp_payload_size_received(peer_max_udp_payload_size);
        }

        mtud
    }

    /// MTU discovery will be disabled and the current MTU will be fixed to the provided value
    pub(crate) fn disabled(plpmtu: u16, min_mtu: u16) -> Self {
        Self::with_state(plpmtu, min_mtu, None)
    }

    fn with_state(current_mtu: u16, min_mtu: u16, state: Option<EnabledMtuDiscovery>) -> Self {
        Self {
            current_mtu,
            state,
            black_hole_detector: BlackHoleDetector::new(min_mtu),
        }
    }

    pub(super) fn reset(&mut self, current_mtu: u16, min_mtu: u16) {
        self.current_mtu = current_mtu;
        if let Some(state) = self.state.take() {
            self.state = Some(EnabledMtuDiscovery::new(state.config));
            self.on_peer_max_udp_payload_size_received(state.peer_max_udp_payload_size);
        }
        self.black_hole_detector = BlackHoleDetector::new(min_mtu);
    }

    /// Returns the current MTU
    pub(crate) fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    pub(crate) fn poll_transmit(
        &mut self,
        now: Instant,
        rtt: Duration,
        next_pn: u64,
    ) -> Option<u16> {
        self.state
            .as_mut()
            .and_then(|state| state.poll_transmit(now, rtt, self.current_mtu, next_pn))
    }

    /// When the search sends its next probe, if one is waiting for its time
    pub(crate) fn next_probe_time(&self, rtt: Duration) -> Option<Instant> {
        match &self.state.as_ref()?.phase {
            Phase::Searching(state) if state.in_flight_probe.is_none() && !state.done() => {
                Some(state.last_probe_time + 5 * rtt)
            }
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the peer's `max_udp_payload_size` transport parameter has
    /// been received
    pub(crate) fn on_peer_max_udp_payload_size_received(&mut self, peer_max_udp_payload_size: u16) {
        self.current_mtu = self.current_mtu.min(peer_max_udp_payload_size);

        if let Some(state) = self.state.as_mut() {
            // It is possible for black hole detection to trigger before the connection has been
            // fully established, if the initial MTU is greater the minimum MTU. We should never
            // send probes before the connection has been fully established and we have received
            // the peer's transport parameters though.
            debug_assert!(
                !matches!(state.phase, Phase::Searching(_)),
                "Transport parameters received after MTU probing started"
            );
            state.peer_max_udp_payload_size = peer_max_udp_payload_size;
        }
    }

    /// Notifies the [`MtuDiscovery`] that a packet has been ACKed
    ///
    /// Returns true if the packet was an MTU probe
    pub(crate) fn on_acked(&mut self, space: SpaceId, pn: u64, len: u16) -> bool {
        // MTU probes are only sent in application data space
        if space != SpaceId::Data {
            return false;
        }

        // Update the state of the MTU search
        if let Some(new_mtu) = self
            .state
            .as_mut()
            .and_then(|state| state.on_probe_acked(pn))
        {
            self.current_mtu = new_mtu;
            trace!(current_mtu = self.current_mtu, "new MTU detected");

            self.black_hole_detector.on_probe_acked(pn, len);
            true
        } else {
            self.black_hole_detector.on_non_probe_acked(pn, len);
            false
        }
    }

    /// Returns the packet number of the in-flight MTU probe, if any
    pub(crate) fn in_flight_mtu_probe(&self) -> Option<u64> {
        match &self.state {
            Some(EnabledMtuDiscovery {
                phase: Phase::Searching(search_state),
                ..
            }) => search_state.in_flight_probe,
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the in-flight MTU probe was lost
    pub(crate) fn on_probe_lost(&mut self) {
        if let Some(state) = &mut self.state {
            state.on_probe_lost();
        }
    }

    /// Notifies the [`MtuDiscovery`] that a non-probe packet was lost
    ///
    /// When done notifying of lost packets, [`MtuDiscovery::black_hole_detected`] must be called, to
    /// ensure the last loss burst is properly processed and to trigger black hole recovery logic if
    /// necessary.
    pub(crate) fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        self.black_hole_detector.on_non_probe_lost(pn, len);
    }

    /// Returns true if a black hole was detected
    ///
    /// Calling this function will close the previous loss burst. If a black hole is detected, the
    /// current MTU will be reset to `min_mtu`.
    pub(crate) fn black_hole_detected(&mut self, now: Instant) -> bool {
        if !self.black_hole_detector.black_hole_detected() {
            return false;
        }

        self.current_mtu = self.black_hole_detector.min_mtu;

        if let Some(state) = &mut self.state {
            state.on_black_hole_detected(now);
        }

        true
    }
}

/// Additional state for enabled MTU discovery
#[derive(Debug, Clone)]
struct EnabledMtuDiscovery {
    phase: Phase,
    peer_max_udp_payload_size: u16,
    config: MtuDiscoveryConfig,
}

impl EnabledMtuDiscovery {
    fn new(config: MtuDiscoveryConfig) -> Self {
        Self {
            phase: Phase::Initial,
            peer_max_udp_payload_size: MAX_UDP_PAYLOAD,
            config,
        }
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    fn poll_transmit(
        &mut self,
        now: Instant,
        rtt: Duration,
        current_mtu: u16,
        next_pn: u64,
    ) -> Option<u16> {
        let start = match self.phase {
            Phase::Initial => true,
            Phase::Complete(Some(next_mtud_activation)) => now >= next_mtud_activation,
            Phase::Searching(_) | Phase::Complete(None) => false,
        };
        if start {
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
                now,
            ));
        }

        let Phase::Searching(state) = &mut self.phase else {
            return None;
        };
        if state.in_flight_probe.is_some() {
            return None;
        }
        if state.done() {
            self.phase = Phase::Complete(None);
            return None;
        }
        let size = state.next_probe(now, rtt)?;
        state.in_flight_probe = Some(next_pn);
        Some(size)
    }

    /// Called when a packet is acknowledged in [`SpaceId::Data`]
    ///
    /// Returns the new `current_mtu` if the packet number corresponds to the in-flight MTU probe
    fn on_probe_acked(&mut self, pn: u64) -> Option<u16> {
        match &mut self.phase {
            Phase::Searching(state) if state.in_flight_probe == Some(pn) => {
                state.in_flight_probe = None;
                Some(state.on_probe_acked())
            }
            _ => None,
        }
    }

    /// Called when the in-flight MTU probe was lost
    fn on_probe_lost(&mut self) {
        // We might no longer be searching, e.g. if a black hole was detected
        if let Phase::Searching(state) = &mut self.phase {
            state.in_flight_probe = None;
            state.on_probe_lost();
        }
    }

    /// Called when a black hole is detected
    fn on_black_hole_detected(&mut self, now: Instant) {
        // Stop searching, if applicable, and set the timer
        let next_mtud_activation = now + self.config.black_hole_cooldown;
        self.phase = Phase::Complete(Some(next_mtud_activation));
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// We haven't started polling yet
    Initial,
    /// We are currently searching for a higher PMTU
    Searching(SearchState),
    /// Searching has completed, for good (quic-go searches once), or, after a black hole, will be
    /// triggered again at the provided instant
    Complete(Option<Instant>),
}

/// XRAY-PATCH §17: quic-go's `mtuFinder`. One probe at a time, 5 RTTs after
/// the search started or the last probe went; it halves the gap to the
/// largest lost size kept (to the smallest after a loss) and stops within
/// `minimum_change + 1` bytes.
#[derive(Debug, Clone, Copy)]
struct SearchState {
    /// The largest acknowledged probe size, or the size the search started from
    min: u16,
    /// The smallest lost probe sizes ascending, the upper bound until lost
    /// probes push it out; [`NO_SIZE`] where unused
    lost: [u16; MAX_LOST_PROBES],
    last_probe_was_lost: bool,
    /// When the last probe was sent, or the search started
    last_probe_time: Instant,
    /// The minimum change to stop the current search
    minimum_change: u16,
    /// The UDP payload size we last sent a probe for
    last_probed_mtu: u16,
    /// Packet number of an in-flight probe (if any)
    in_flight_probe: Option<u64>,
}

impl SearchState {
    /// Creates a new search state from `lower_bound` (the upper bound is derived from the config
    /// and the peer's `max_udp_payload_size` transport parameter)
    fn new(
        lower_bound: u16,
        peer_max_udp_payload_size: u16,
        config: &MtuDiscoveryConfig,
        now: Instant,
    ) -> Self {
        let min = lower_bound.min(peer_max_udp_payload_size);
        let upper_bound = config.upper_bound.clamp(min, peer_max_udp_payload_size);
        Self {
            min,
            lost: [upper_bound, NO_SIZE, NO_SIZE],
            last_probe_was_lost: false,
            last_probe_time: now,
            minimum_change: config.minimum_change,
            last_probed_mtu: min,
            in_flight_probe: None,
        }
    }

    /// quic-go `max`: the largest lost size kept
    fn max(&self) -> u16 {
        self.lost
            .iter()
            .copied()
            .take_while(|size| *size != NO_SIZE)
            .last()
            .unwrap_or(self.min)
    }

    fn done(&self) -> bool {
        self.max().saturating_sub(self.min) <= self.minimum_change + 1
    }

    /// The next probe's size, once 5 RTTs passed since the last one
    fn next_probe(&mut self, now: Instant, rtt: Duration) -> Option<u16> {
        if now < self.last_probe_time + 5 * rtt {
            return None;
        }
        let upper = match self.last_probe_was_lost {
            true => self.lost[0],
            false => self.max(),
        };
        self.last_probe_time = now;
        self.last_probed_mtu = ((self.min as u32 + upper as u32) / 2) as u16;
        Some(self.last_probed_mtu)
    }

    fn on_probe_acked(&mut self) -> u16 {
        let size = self.last_probed_mtu;
        self.min = size;
        self.last_probe_was_lost = false;
        let larger = self.lost.iter().position(|lost| size < *lost).unwrap_or(0);
        self.lost.copy_within(larger.., 0);
        self.lost[MAX_LOST_PROBES - larger..].fill(NO_SIZE);
        size
    }

    fn on_probe_lost(&mut self) {
        let size = self.last_probed_mtu;
        self.last_probe_was_lost = true;
        if let Some(at) = self.lost.iter().position(|lost| size < *lost) {
            self.lost.copy_within(at..MAX_LOST_PROBES - 1, at + 1);
            self.lost[at] = size;
        }
    }
}

/// Judges whether packet loss might indicate a drop in MTU
///
/// Our MTU black hole detection scheme is a heuristic based on the order in which packets were sent
/// (the packet number order), their sizes, and which are deemed lost.
///
/// First, contiguous groups of lost packets ("loss bursts") are aggregated, because a group of
/// packets all lost together were probably lost for the same reason.
///
/// A loss burst is deemed "suspicious" if it contains no packets that are (a) smaller than the
/// minimum MTU or (b) smaller than a more recent acknowledged packet, because such a burst could be
/// fully explained by a reduction in MTU.
///
/// When the number of suspicious loss bursts exceeds [`BLACK_HOLE_THRESHOLD`], we judge the
/// evidence for an MTU black hole to be sufficient.
#[derive(Clone)]
struct BlackHoleDetector {
    /// Packet loss bursts currently considered suspicious
    suspicious_loss_bursts: Vec<LossBurst>,
    /// Loss burst currently being aggregated, if any
    current_loss_burst: Option<CurrentLossBurst>,
    /// Packet number of the biggest packet larger than `min_mtu` which we've received
    /// acknowledgment of more recently than any suspicious loss burst, if any
    largest_post_loss_packet: u64,
    /// The maximum of `min_mtu` and the size of `largest_post_loss_packet`, or exactly `min_mtu` if
    /// no larger packets have been received since the most recent loss burst.
    acked_mtu: u16,
    /// Packet numbers and sizes of the delivered packets larger than `min_mtu` that no more recently
    /// transmitted delivery matches in size. The numbers go up and the sizes down, so there are at
    /// most as many as sizes between `min_mtu` and the MTU. Unlike `acked_mtu`, this includes packets
    /// smaller than the largest size seen, which is most traffic once MTU discovery has reached the
    /// path MTU.
    deliveries: Vec<(u64, u16)>,
    /// The UDP payload size guaranteed to be supported by the network
    min_mtu: u16,
}

impl BlackHoleDetector {
    fn new(min_mtu: u16) -> Self {
        Self {
            suspicious_loss_bursts: Vec::with_capacity(BLACK_HOLE_THRESHOLD + 1),
            current_loss_burst: None,
            largest_post_loss_packet: 0,
            acked_mtu: min_mtu,
            deliveries: Vec::new(),
            min_mtu,
        }
    }

    /// Records a delivered packet as evidence against loss bursts sent before it
    fn record_delivery(&mut self, pn: u64, len: u16) {
        // Bursts containing packets no larger than `min_mtu` are never suspicious
        if len <= self.min_mtu {
            return;
        }
        let newer = self.deliveries.partition_point(|&(other, _)| other < pn);
        if self.largest_delivery_from(newer) >= len {
            return;
        }
        let larger = self.deliveries[..newer].partition_point(|&(_, other)| other > len);
        self.deliveries.splice(larger..newer, [(pn, len)]);
    }

    /// Size of the largest of `deliveries` from `index` on, which is the first, or 0
    fn largest_delivery_from(&self, index: usize) -> u16 {
        self.deliveries.get(index).map_or(0, |&(_, len)| len)
    }

    fn on_probe_acked(&mut self, pn: u64, len: u16) {
        self.record_delivery(pn, len);
        // MTU probes are always larger than the previous MTU, so no previous loss bursts are
        // suspicious. At most one MTU probe is in flight at a time, so we don't need to worry about
        // reordering between them.
        self.suspicious_loss_bursts.clear();
        self.acked_mtu = len;
        // This might go backwards, but that's okay: a successful ACK means we haven't yet judged a
        // more recently sent packet lost, and we just want to track the largest packet that's been
        // successfully delivered more recently than a loss.
        self.largest_post_loss_packet = pn;
    }

    fn on_non_probe_acked(&mut self, pn: u64, len: u16) {
        self.record_delivery(pn, len);
        if len < self.acked_mtu {
            // Smaller than the largest delivery seen since the most recent suspicious loss burst.
            // It cannot raise `acked_mtu`, but `record_delivery` keeps it as evidence against the
            // loss bursts it follows.
            return;
        }
        if len == self.acked_mtu {
            // Another delivery of the largest size seen since the most recent suspicious loss
            // burst. It doesn't raise `acked_mtu`, but loss bursts that precede it cannot be
            // explained by an MTU reduction either, so remember it as the newest such delivery.
            self.largest_post_loss_packet = self.largest_post_loss_packet.max(pn);
            return;
        }
        self.acked_mtu = len;
        // This might go backwards, but that's okay as described in `on_probe_acked`.
        self.largest_post_loss_packet = pn;
        // Loss bursts packets smaller than this are retroactively deemed non-suspicious.
        self.suspicious_loss_bursts
            .retain(|burst| burst.smallest_packet_size > len);
    }

    fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        // A loss burst is a group of consecutive packets that are declared lost, so a distance
        // greater than 1 indicates a new burst
        let end_last_burst = self
            .current_loss_burst
            .as_ref()
            .is_some_and(|current| pn - current.latest_non_probe != 1);

        if end_last_burst {
            self.finish_loss_burst();
        }

        self.current_loss_burst = Some(CurrentLossBurst {
            latest_non_probe: pn,
            smallest_packet_size: self
                .current_loss_burst
                .map_or(len, |prev| cmp::min(prev.smallest_packet_size, len)),
        });
    }

    fn black_hole_detected(&mut self) -> bool {
        self.finish_loss_burst();

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            return false;
        }

        self.suspicious_loss_bursts.clear();

        true
    }

    /// Marks the end of the current loss burst, checking whether it was suspicious
    fn finish_loss_burst(&mut self) {
        let Some(burst) = self.current_loss_burst.take() else {
            return;
        };
        let newer = self
            .deliveries
            .partition_point(|&(pn, _)| pn <= burst.latest_non_probe);
        // If a loss burst contains a packet smaller than the minimum MTU or a more recently
        // transmitted packet, it is not suspicious.
        if burst.smallest_packet_size <= self.min_mtu
            || (burst.latest_non_probe < self.largest_post_loss_packet
                && burst.smallest_packet_size <= self.acked_mtu)
            || burst.smallest_packet_size <= self.largest_delivery_from(newer)
        {
            return;
        }
        // The loss burst is now deemed suspicious.

        // A suspicious loss burst more recent than `largest_post_loss_packet` invalidates it. This
        // makes `acked_mtu` a conservative approximation. Ideally we'd update `safe_mtu` and
        // `largest_post_loss_packet` to describe the largest acknowledged packet sent later than
        // this burst, but that would require tracking the size of an unpredictable number of
        // recently acknowledged packets, and erring on the side of false positives is safe.
        if burst.latest_non_probe > self.largest_post_loss_packet {
            self.acked_mtu = self.min_mtu;
        }

        let burst = LossBurst {
            smallest_packet_size: burst.smallest_packet_size,
        };

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            self.suspicious_loss_bursts.push(burst);
            return;
        }

        // To limit memory use, only track the most suspicious loss bursts.
        let smallest = self
            .suspicious_loss_bursts
            .iter_mut()
            .min_by_key(|prev| prev.smallest_packet_size)
            .filter(|prev| prev.smallest_packet_size < burst.smallest_packet_size);
        if let Some(smallest) = smallest {
            *smallest = burst;
        }
    }

    #[cfg(test)]
    fn suspicious_loss_burst_count(&self) -> usize {
        self.suspicious_loss_bursts.len()
    }

    #[cfg(test)]
    fn largest_non_probe_lost(&self) -> Option<u64> {
        self.current_loss_burst.as_ref().map(|x| x.latest_non_probe)
    }
}

#[derive(Copy, Clone)]
struct LossBurst {
    smallest_packet_size: u16,
}

#[derive(Copy, Clone)]
struct CurrentLossBurst {
    smallest_packet_size: u16,
    latest_non_probe: u64,
}

/// quic-go `maxLostMTUProbes`: the lost probe sizes a search keeps
const MAX_LOST_PROBES: usize = 3;
/// quic-go `InvalidByteCount`: an unused [`SearchState::lost`] slot
const NO_SIZE: u16 = u16::MAX;
/// Maximum number of suspicious loss bursts that will not trigger black hole detection
const BLACK_HOLE_THRESHOLD: usize = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Duration;
    use crate::MAX_UDP_PAYLOAD;
    use crate::packet::SpaceId;
    use assert_matches::assert_matches;
    use rand::{RngExt, SeedableRng, rngs::StdRng};

    fn default_mtud() -> MtuDiscovery {
        let config = MtuDiscoveryConfig::default();
        MtuDiscovery::new(1_200, 1_200, None, config)
    }

    fn completed(mtud: &MtuDiscovery) -> bool {
        matches!(mtud.state.as_ref().unwrap().phase, Phase::Complete(_))
    }

    const RTT: Duration = Duration::from_millis(100);

    /// Drives mtud until it reaches `Phase::Completed`, a probe 5 RTTs after the last
    fn drive_to_completion(
        mtud: &mut MtuDiscovery,
        mut now: Instant,
        link_payload_size_limit: u16,
    ) -> Vec<u16> {
        let mut probed_sizes = Vec::new();
        assert_eq!(
            mtud.poll_transmit(now, RTT, 0),
            None,
            "a search starts without a probe"
        );
        for probe_pn in 1..100 {
            now += 5 * RTT;
            let result = mtud.poll_transmit(now, RTT, probe_pn);

            if completed(mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            let probe_size = result.unwrap();
            probed_sizes.push(probe_size);

            if probe_size <= link_payload_size_limit {
                mtud.on_acked(SpaceId::Data, probe_pn, probe_size);
            } else {
                mtud.on_probe_lost();
            }
        }
        probed_sizes
    }

    #[test]
    fn mtu_discovery_disabled_does_nothing() {
        let mut mtud = MtuDiscovery::disabled(1_200, 1_200);
        let probe_size = mtud.poll_transmit(Instant::now(), RTT, 0);
        assert_eq!(probe_size, None);
    }

    #[test]
    fn mtu_discovery_with_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = default_mtud();

        mtud.on_peer_max_udp_payload_size_received(1300);
        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1300);
        assert_eq!(mtud.current_mtu, 1287);
        let expected_probed_sizes = &[1250, 1275, 1287];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_previous_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = MtuDiscovery::new(1500, 1_200, Some(1400), MtuDiscoveryConfig::default());

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1400);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.current_mtu, 1400);
        assert!(probed_sizes.is_empty());
        assert!(completed(&mtud));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Transport parameters received after MTU probing started")]
    fn mtu_discovery_with_peer_max_udp_payload_size_during_search_panics() {
        let mut mtud = default_mtud();
        assert!(mtud.poll_transmit(Instant::now(), RTT, 0).is_none());
        assert!(matches!(
            mtud.state.as_ref().unwrap().phase,
            Phase::Searching(_)
        ));
        mtud.on_peer_max_udp_payload_size_received(1300);
    }

    /// quic-go's search from its 1280-byte packets on a 1500-byte link, and
    /// on a 1300-byte one (sizes from quic-go `mtuFinder`).
    #[test]
    fn mtu_discovery_probes_like_quic_go() {
        for (limit, expected, mtu) in [
            (1500, &[1366, 1409, 1430, 1441][..], 1441),
            (
                1300,
                &[1366, 1323, 1301, 1290, 1328, 1295, 1311, 1298, 1310],
                1298,
            ),
        ] {
            let mut mtud = MtuDiscovery::new(1280, 1280, None, MtuDiscoveryConfig::default());
            assert_eq!(
                drive_to_completion(&mut mtud, Instant::now(), limit),
                expected
            );
            assert_eq!(mtud.current_mtu, mtu);
        }
    }

    /// quic-go sends a probe 5 RTTs after the search started or the last probe.
    #[test]
    fn mtu_discovery_waits_five_rtts_between_probes() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        assert_eq!(mtud.poll_transmit(now, RTT, 1), None);
        assert_eq!(
            mtud.poll_transmit(now + 5 * RTT - Duration::from_millis(1), RTT, 1),
            None
        );
        assert_eq!(mtud.poll_transmit(now + 5 * RTT, RTT, 1), Some(1326));
        mtud.on_acked(SpaceId::Data, 1, 1_326);
        assert_eq!(mtud.poll_transmit(now + 9 * RTT, RTT, 2), None);
        assert_eq!(mtud.poll_transmit(now + 10 * RTT, RTT, 2), Some(1389));
    }

    #[test]
    fn mtu_discovery_with_1500_limit() {
        let mut mtud = default_mtud();

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[1326, 1389, 1420, 1436];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1436);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_no_lost_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        drive_to_completion(&mut mtud, Instant::now(), u16::MAX);

        assert_eq!(mtud.current_mtu, 65511);
        assert!(completed(&mtud));
    }

    /// XRAY-PATCH §18: quic-go searches once; a finished search never runs again.
    #[test]
    fn mtu_discovery_never_runs_again() {
        let mut mtud = default_mtud();
        let now = Instant::now();
        drive_to_completion(&mut mtud, now, 1_500);
        let later = now + Duration::from_secs(3600);
        assert_eq!(mtud.poll_transmit(later, RTT, 1_000), None);
        assert_eq!(mtud.next_probe_time(RTT), None);
        assert!(completed(&mtud));
    }

    #[test]
    fn black_hole_detector_ignores_burst_containing_non_suspicious_packet() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300);
        mtud.on_non_probe_lost(3, 1300);
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        mtud.on_non_probe_lost(4, 800);
        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn black_hole_detector_counts_burst_containing_only_suspicious_packets() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300);
        mtud.on_non_probe_lost(3, 1300);
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 1);
    }

    #[test]
    fn black_hole_detector_ignores_empty_burst() {
        let mut mtud = default_mtud();
        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn mtu_discovery_disabled_lost_four_packet_bursts_triggers_black_hole_detection() {
        let mut mtud = MtuDiscovery::disabled(1_400, 1_250);
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1250);
        assert_matches!(mtud.state, None);
    }

    #[test]
    fn mtu_discovery_lost_two_packet_bursts_does_not_trigger_black_hole_detection() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..2 {
            mtud.on_non_probe_lost(i, 1300);
            assert!(!mtud.black_hole_detected(now));
        }
    }

    #[test]
    fn mtu_discovery_lost_four_packet_bursts_triggers_black_hole_detection_and_resets_timer() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1200);
        if let Phase::Complete(next_mtud_activation) = mtud.state.unwrap().phase {
            assert_eq!(next_mtud_activation, Some(now + Duration::from_secs(60)));
        } else {
            panic!("Unexpected MTUD phase!");
        }
    }

    // Loss of packets larger than have been acknowledged should indicate a black hole
    #[test]
    fn simple_black_hole_detection() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1300);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        // But not before `BLACK_HOLE_THRESHOLD + 1` bursts
        assert!(!bhd.black_hole_detected());
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        assert!(bhd.black_hole_detected());
    }

    // Loss of packets followed in transmission order by confirmation of a larger packet should not
    // indicate a black hole
    #[test]
    fn non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        assert!(!bhd.black_hole_detected());
    }

    // Loss of packets smaller than have been acknowledged previously should still indicate a black
    // hole
    #[test]
    fn dynamic_mtu_reduction() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        assert!(bhd.black_hole_detected());
    }

    // Bursts containing heterogeneous packets are judged based on the smallest
    #[test]
    fn mixed_non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500);
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1300);
        }
        assert!(!bhd.black_hole_detected());
    }

    // Multi-packet bursts are only counted once
    #[test]
    fn bursts_count_once() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500);
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1500);
        }
        assert!(!bhd.black_hole_detected());
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 3, 1500);
        assert!(bhd.black_hole_detected());
    }

    // Non-suspicious bursts don't interfere with detection of suspicious bursts
    #[test]
    fn interleaved_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 4, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 4, 1500);
            bhd.on_non_probe_lost(i as u64 * 4 + 2, 1300);
        }
        assert!(bhd.black_hole_detected());
    }

    // Bursts that are non-suspicious before a delivered packet become suspicious past it
    #[test]
    fn suspicious_after_acked() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1300);
        }
        assert!(
            !bhd.black_hole_detected(),
            "1300 byte losses preceding a 1400 byte delivery are not suspicious"
        );
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2, 1300);
        }
        assert!(
            bhd.black_hole_detected(),
            "1300 byte losses following a 1400 byte delivery are suspicious"
        );
    }

    // Loss bursts that precede the delivery of another packet of the largest size seen so far
    // are not suspicious: that delivery proves the path still carries packets of that size, even
    // though it does not raise `acked_mtu`. This is the steady state of a bulk transfer, where
    // every packet is full-size and one ACK typically both confirms new packets and reveals
    // older losses.
    #[test]
    fn equal_size_delivery_clears_preceding_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        // A full-size packet was delivered long ago...
        bhd.on_non_probe_acked(0, 1400);
        // ...and a newer full-size packet is delivered now, before loss detection runs
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        // Loss detection then reveals bursts that were transmitted before that delivery
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1400);
        }
        assert!(
            !bhd.black_hole_detected(),
            "full-size losses preceding a full-size delivery are not suspicious"
        );
        // Full-size losses transmitted after the last delivery are still suspicious
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2 + 1, 1400);
        }
        assert!(
            bhd.black_hole_detected(),
            "full-size losses following the last full-size delivery are suspicious"
        );
    }

    // Acknowledgment of a packet marks prior loss bursts with the same packet size as
    // non-suspicious
    #[test]
    fn retroactively_non_suspicious() {
        let mut bhd = BlackHoleDetector::new(1200);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        bhd.on_non_probe_acked(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 2 + 1, 1400);
        assert!(!bhd.black_hole_detected());
    }

    // Loss bursts that precede the delivery of a packet at least as large are not suspicious,
    // even when that packet is smaller than `acked_mtu`. This is the steady state of traffic
    // whose packets are mostly below the path MTU, such as DATAGRAM frames carrying tunneled
    // packets: MTU discovery reaches the full size, but nearly every later packet is smaller.
    #[test]
    fn sub_mtu_delivery_clears_preceding_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        // A full-size packet (e.g. an MTU probe) was delivered long ago...
        bhd.on_non_probe_acked(0, 1452);
        // ...and a newer, smaller packet is delivered now, before loss detection runs
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1300);
        // Loss detection then reveals bursts of the same smaller size, transmitted before it
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1300);
        }
        assert!(
            !bhd.black_hole_detected(),
            "1300 byte losses preceding a 1300 byte delivery are not suspicious"
        );
        // Losses transmitted after the last delivery are still suspicious
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2 + 1, 1300);
        }
        assert!(
            bhd.black_hole_detected(),
            "1300 byte losses following the last delivery are suspicious"
        );
    }

    // A newer delivery smaller than the lost packets is no evidence against an MTU reduction
    #[test]
    fn smaller_delivery_does_not_clear_larger_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1452);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1300);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1452);
        }
        assert!(
            bhd.black_hole_detected(),
            "1452 byte losses followed only by a 1300 byte delivery are suspicious"
        );
    }

    // The most recently transmitted delivery is the evidence, whatever its size relative to
    // `acked_mtu`
    #[test]
    fn newest_delivery_is_the_evidence() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1452);
        bhd.on_non_probe_acked(100, 1300);
        bhd.on_non_probe_acked(101, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1350);
        }
        assert!(
            !bhd.black_hole_detected(),
            "the newest delivery, 1400 bytes, clears the earlier 1350 byte losses"
        );
    }

    // An acknowledgment of an older packet arriving late does not replace newer evidence
    #[test]
    fn late_older_acknowledgment_keeps_newer_evidence() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1452);
        bhd.on_non_probe_acked(101, 1300);
        bhd.on_non_probe_acked(100, 1250);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1300);
        }
        assert!(
            !bhd.black_hole_detected(),
            "packet 101 (1300 bytes) still clears the earlier 1300 byte losses"
        );
    }

    // A small packet delivered after a large one leaves the large one's evidence in place
    #[test]
    fn smaller_delivery_keeps_larger_evidence() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_probe_acked(0, 1400);
        bhd.on_non_probe_acked(100, 1366);
        bhd.on_non_probe_acked(101, 1304);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1366);
        }
        assert!(
            !bhd.black_hole_detected(),
            "packet 100 (1366 bytes) clears the earlier 1366 byte losses"
        );
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 103, 1366);
        }
        assert!(
            bhd.black_hole_detected(),
            "1366 byte losses after packet 100 are suspicious"
        );
    }

    // In whatever order packets are acknowledged, `deliveries` answers as the full history would
    // and holds each size at most once
    #[test]
    fn deliveries_are_bounded_and_complete() {
        const MIN: u16 = 1200;
        const MAX: u16 = 1240;
        let mut rng = StdRng::seed_from_u64(0);
        let mut bhd = BlackHoleDetector::new(MIN);
        let mut history = Vec::new();
        for n in 0..5_000u64 {
            let pn = n + rng.random_range(0..400);
            if history.iter().any(|&(other, _)| other == pn) {
                continue;
            }
            let len = rng.random_range(MIN - 5..=MAX);
            bhd.record_delivery(pn, len);
            history.push((pn, len));
            assert!(
                bhd.deliveries
                    .windows(2)
                    .all(|w| w[0].0 < w[1].0 && w[0].1 > w[1].1)
            );
            assert!(bhd.deliveries.len() <= usize::from(MAX - MIN));

            let lost = rng.random_range(0..n + 400);
            let expected = history
                .iter()
                .filter(|&&(pn, len)| pn > lost && len > MIN)
                .map(|&(_, len)| len)
                .max();
            let index = bhd.deliveries.partition_point(|&(pn, _)| pn <= lost);
            assert_eq!(bhd.largest_delivery_from(index), expected.unwrap_or(0));
        }

        // The longest it gets: every size once, the largest first
        let mut bhd = BlackHoleDetector::new(MIN);
        for (pn, len) in (MIN - 5..=MAX).rev().enumerate() {
            bhd.record_delivery(pn as u64, len);
        }
        assert_eq!(bhd.deliveries.len(), usize::from(MAX - MIN));
        bhd.record_delivery(1_000, MAX);
        assert_eq!(bhd.deliveries, [(1_000, MAX)]);
    }
}
