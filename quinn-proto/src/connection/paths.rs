use std::{cmp, collections::BTreeMap, mem, net::SocketAddr};

use tracing::trace;

use super::{
    mtud::MtuDiscovery,
    neqo_ecn::NeqoEcn,
    pacing::Pacer,
    spaces::{PacketSpace, SentPacket},
};
use crate::{
    Duration, Instant, TIMER_GRANULARITY, TransportConfig, congestion, frame,
    packet::{PacketNumber, SpaceId},
};

#[cfg(feature = "qlog")]
use qlog::events::quic::MetricsUpdated;

/// Description of a particular network path
pub(super) struct PathData {
    pub(super) remote: SocketAddr,
    pub(super) rtt: RttEstimator,
    /// Whether we're enabling ECN on outgoing packets
    pub(super) sending_ecn: bool,
    /// neqo's ECN validation, which a Firefox client follows instead (ferrum patch 27)
    pub(super) neqo_ecn: Option<NeqoEcn>,
    /// Congestion controller state
    pub(super) congestion: Box<dyn congestion::Controller>,
    /// Pacing state
    pub(super) pacing: Pacer,
    pub(super) challenge: Option<u64>,
    pub(super) challenge_pending: bool,
    /// Whether we're certain the peer can both send and receive on this address
    ///
    /// Initially equal to `use_stateless_retry` for servers, and becomes false again on every
    /// migration. Always true for clients.
    pub(super) validated: bool,
    /// Total size of all UDP datagrams sent on this path
    pub(super) total_sent: u64,
    /// Total size of all UDP datagrams received on this path
    pub(super) total_recvd: u64,
    /// The state of the MTU discovery process
    pub(super) mtud: MtuDiscovery,
    /// Packet number of the first packet sent after an RTT sample was collected on this path
    ///
    /// Used in persistent congestion determination.
    pub(super) first_packet_after_rtt_sample: Option<(SpaceId, u64)>,
    pub(super) in_flight: InFlight,
    pub(super) reordering: Reordering,
    /// XRAY-PATCH 53: the packets acknowledged by ACKs that overtook others, until the ACKs in order
    /// tell of them too
    pub(super) told_early: BTreeMap<u64, ToldEarly>,
    /// XRAY-PATCH 53: the last packet that brought such an ACK
    pub(super) last_early_ack: u64,
    window_in_packets: Option<u64>,
    /// XRAY-PATCH 61: the first packet whose answer measures this path
    pub(super) measured_from: u64,
    /// Number of the first packet sent on this path
    ///
    /// Used to determine whether a packet was sent on an earlier path. Insufficient to determine if
    /// a packet was sent on a later path.
    first_packet: Option<u64>,

    /// Snapshot of the qlog recovery metrics
    #[cfg(feature = "qlog")]
    recovery_metrics: RecoveryMetrics,

    /// Tag uniquely identifying a path in a connection
    generation: u64,
}

impl PathData {
    pub(super) fn new(
        remote: SocketAddr,
        allow_mtud: bool,
        peer_max_udp_payload_size: Option<u16>,
        generation: u64,
        now: Instant,
        config: &TransportConfig,
    ) -> Self {
        let congestion = config
            .congestion_controller_factory
            .clone()
            .build(now, config.get_initial_mtu());
        Self {
            remote,
            rtt: RttEstimator::new(config.initial_rtt),
            sending_ecn: true,
            neqo_ecn: None,
            pacing: Pacer::new(
                config.initial_rtt,
                congestion.initial_window(),
                config.get_initial_mtu(),
                now,
            ),
            congestion,
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: config
                .mtu_discovery_config
                .as_ref()
                .filter(|_| allow_mtud)
                .map_or(
                    MtuDiscovery::disabled(config.get_initial_mtu(), config.min_mtu),
                    |mtud_config| {
                        MtuDiscovery::new(
                            config.get_initial_mtu(),
                            config.min_mtu,
                            peer_max_udp_payload_size,
                            mtud_config.clone(),
                        )
                    },
                ),
            first_packet_after_rtt_sample: None,
            in_flight: InFlight::new(),
            reordering: Reordering::default(),
            told_early: BTreeMap::new(),
            last_early_ack: 0,
            window_in_packets: None,
            measured_from: 0,
            first_packet: None,
            #[cfg(feature = "qlog")]
            recovery_metrics: RecoveryMetrics::default(),
            generation,
        }
    }

    pub(super) fn from_previous(
        remote: SocketAddr,
        prev: &Self,
        generation: u64,
        now: Instant,
    ) -> Self {
        let congestion = prev.congestion.clone_box();
        let smoothed_rtt = prev.rtt.get();
        Self {
            remote,
            rtt: prev.rtt,
            pacing: Pacer::new(smoothed_rtt, congestion.window(), prev.current_mtu(), now),
            sending_ecn: true,
            neqo_ecn: None,
            congestion,
            challenge: None,
            challenge_pending: false,
            validated: false,
            total_sent: 0,
            total_recvd: 0,
            mtud: prev.mtud.clone(),
            first_packet_after_rtt_sample: prev.first_packet_after_rtt_sample,
            in_flight: InFlight::new(),
            reordering: prev.reordering,
            told_early: BTreeMap::new(),
            last_early_ack: 0,
            window_in_packets: prev.window_in_packets,
            measured_from: 0,
            first_packet: None,
            #[cfg(feature = "qlog")]
            recovery_metrics: prev.recovery_metrics.clone(),
            generation,
        }
    }

    /// Resets RTT, congestion control, pacing and MTU states.
    ///
    /// This is useful when it is known the underlying path has changed.
    pub(super) fn reset(&mut self, now: Instant, config: &TransportConfig) {
        self.rtt = RttEstimator::new(config.initial_rtt);
        self.reordering = Reordering::default();
        self.told_early.clear();
        self.congestion = config
            .congestion_controller_factory
            .clone()
            .build(now, config.get_initial_mtu());
        self.mtud.reset(config.get_initial_mtu(), config.min_mtu);
        if self.window_in_packets.is_some() {
            self.update_window_in_packets();
        }
        self.pacing = Pacer::new(
            self.rtt.get(),
            self.congestion.initial_window(),
            self.current_mtu(),
            now,
        );
    }

    /// Indicates whether we're a server that hasn't validated the peer's address and hasn't
    /// received enough data from the peer to permit sending `bytes_to_send` additional bytes
    pub(super) fn anti_amplification_blocked(&self, bytes_to_send: u64) -> bool {
        !self.validated && self.total_recvd * 3 < self.total_sent + bytes_to_send
    }

    /// Returns the path's current MTU
    pub(super) fn current_mtu(&self) -> u16 {
        self.mtud.current_mtu()
    }

    /// XRAY-PATCH 52: what is answered now was overtaken
    pub(super) fn came_late(&mut self, now: Instant, late: Late) {
        self.reordering.see(now, late);
        // XRAY-PATCH 53: what overtook others may have set it
        if let Some(least) = self.reordering.least_in_order {
            self.rtt.min = self.rtt.min.max(least);
        }
    }

    /// XRAY-PATCH 53: moves to `told` what the ACK in the packet `number`, which overtook no other,
    /// tells of after one that did. Returns the number of the oldest, and when it was sent unless it
    /// overtook others.
    pub(super) fn tell_in_order(
        &mut self,
        ack_number: u64,
        ack: &frame::Ack,
        told: &mut Vec<(u64, u64)>,
    ) -> Option<(u64, Option<Instant>)> {
        let everything = (ack_number > self.last_early_ack).then_some(0..=u64::MAX);
        let mut oldest = None;
        for range in everything.into_iter().chain(ack.iter()) {
            while let Some((&number, &packet)) = self.told_early.range(range.clone()).next() {
                self.told_early.remove(&number);
                told.push((number, packet.size));
                let measures = ack_number < packet.told_by;
                oldest = oldest
                    .into_iter()
                    .chain(measures.then_some((number, packet.sent_in_order)))
                    .min();
            }
        }
        oldest
    }

    /// XRAY-PATCH 56: the first packet neither lost nor known to a controller as acknowledged
    pub(super) fn oldest_untold(&self, space: &PacketSpace) -> Option<u64> {
        let early = self.told_early.first_key_value().map(|(&pn, _)| pn);
        space.oldest_unanswered().into_iter().chain(early).min()
    }

    /// XRAY-PATCH 55: the number of a 0-RTT or 1-RTT packet, as long as Chrome or nginx makes it
    pub(super) fn packet_number(&self, n: u64, space: &PacketSpace) -> PacketNumber {
        match self.window_in_packets {
            Some(window) => {
                PacketNumber::like_chrome(n, n.saturating_sub(space.awaited).max(window))
            }
            None => PacketNumber::new(n, space.awaited.saturating_sub(1)),
        }
    }

    pub(super) fn update_window_in_packets(&mut self) {
        let window = self.congestion.window() / u64::from(self.current_mtu());
        self.window_in_packets = Some(window);
    }

    /// XRAY-PATCH §14: the estimate for a controller, `None` before a sample
    pub(super) fn rtt_sample(&self, in_order: Option<Duration>) -> Option<congestion::RttSample> {
        Some(congestion::RttSample {
            smoothed: self.rtt.smoothed?,
            min: self.rtt.min,
            in_order,
            reorders: self.reordering.is_seen(),
        })
    }

    /// Account for transmission of `packet` with number `pn` in `space`
    pub(super) fn sent(&mut self, pn: u64, packet: SentPacket, space: &mut PacketSpace) {
        self.in_flight.insert(&packet);
        if self.first_packet.is_none() {
            self.first_packet = Some(pn);
        }
        if let Some(forgotten) = space.sent(pn, packet) {
            self.remove_in_flight(&forgotten);
        }
    }

    /// Remove `packet` with number `pn` from this path's congestion control counters, or return
    /// `false` if `pn` was sent before this path was established.
    pub(super) fn remove_in_flight(&mut self, packet: &SentPacket) -> bool {
        if packet.path_generation != self.generation {
            return false;
        }
        self.in_flight.remove(packet);
        true
    }

    #[cfg(feature = "qlog")]
    pub(super) fn qlog_recovery_metrics(&mut self, pto_count: u32) -> Option<MetricsUpdated> {
        let controller_metrics = self.congestion.metrics();

        let metrics = RecoveryMetrics {
            min_rtt: Some(self.rtt.min),
            smoothed_rtt: Some(self.rtt.get()),
            latest_rtt: Some(self.rtt.latest),
            rtt_variance: Some(self.rtt.var),
            pto_count: Some(pto_count),
            bytes_in_flight: Some(self.in_flight.bytes),
            packets_in_flight: Some(self.in_flight.ack_eliciting),

            congestion_window: Some(controller_metrics.congestion_window),
            ssthresh: controller_metrics.ssthresh,
            pacing_rate: controller_metrics.pacing_rate,
        };

        let event = metrics.to_qlog_event(&self.recovery_metrics);
        self.recovery_metrics = metrics;
        event
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
}

/// Congestion metrics as described in [`recovery_metrics_updated`].
///
/// [`recovery_metrics_updated`]: https://datatracker.ietf.org/doc/html/draft-ietf-quic-qlog-quic-events.html#name-recovery_metrics_updated
#[cfg(feature = "qlog")]
#[derive(Default, Clone, PartialEq)]
#[non_exhaustive]
struct RecoveryMetrics {
    pub min_rtt: Option<Duration>,
    pub smoothed_rtt: Option<Duration>,
    pub latest_rtt: Option<Duration>,
    pub rtt_variance: Option<Duration>,
    pub pto_count: Option<u32>,
    pub bytes_in_flight: Option<u64>,
    pub packets_in_flight: Option<u64>,
    pub congestion_window: Option<u64>,
    pub ssthresh: Option<u64>,
    pub pacing_rate: Option<u64>,
}

#[cfg(feature = "qlog")]
impl RecoveryMetrics {
    /// Retain only values that have been updated since the last snapshot.
    fn retain_updated(&self, previous: &Self) -> Self {
        macro_rules! keep_if_changed {
            ($name:ident) => {
                if previous.$name == self.$name {
                    None
                } else {
                    self.$name
                }
            };
        }

        Self {
            min_rtt: keep_if_changed!(min_rtt),
            smoothed_rtt: keep_if_changed!(smoothed_rtt),
            latest_rtt: keep_if_changed!(latest_rtt),
            rtt_variance: keep_if_changed!(rtt_variance),
            pto_count: keep_if_changed!(pto_count),
            bytes_in_flight: keep_if_changed!(bytes_in_flight),
            packets_in_flight: keep_if_changed!(packets_in_flight),
            congestion_window: keep_if_changed!(congestion_window),
            ssthresh: keep_if_changed!(ssthresh),
            pacing_rate: keep_if_changed!(pacing_rate),
        }
    }

    /// Emit a `MetricsUpdated` event containing only updated values
    fn to_qlog_event(&self, previous: &Self) -> Option<MetricsUpdated> {
        let updated = self.retain_updated(previous);

        if updated == Self::default() {
            return None;
        }

        Some(MetricsUpdated {
            min_rtt: updated.min_rtt.map(|rtt| rtt.as_secs_f32()),
            smoothed_rtt: updated.smoothed_rtt.map(|rtt| rtt.as_secs_f32()),
            latest_rtt: updated.latest_rtt.map(|rtt| rtt.as_secs_f32()),
            rtt_variance: updated.rtt_variance.map(|rtt| rtt.as_secs_f32()),
            pto_count: updated
                .pto_count
                .map(|count| count.try_into().unwrap_or(u16::MAX)),
            bytes_in_flight: updated.bytes_in_flight,
            packets_in_flight: updated.packets_in_flight,
            congestion_window: updated.congestion_window,
            ssthresh: updated.ssthresh,
            pacing_rate: updated.pacing_rate,
        })
    }
}

/// XRAY-PATCH 52: how late the packets came that at least [`TransportConfig::packet_threshold`]
/// later ones overtook, forgotten 10 to 20 s after the last of them
#[derive(Copy, Clone, Default)]
pub(super) struct Reordering {
    /// The most in the present period and in the one before
    seen: [Option<Late>; 2],
    since: Option<Instant>,
    /// XRAY-PATCH 53: the last round trip measured
    last: Duration,
    /// XRAY-PATCH 53: the least round trip of the packets that overtook no other
    least_in_order: Option<Duration>,
}

/// XRAY-PATCH 53: how many of them are kept from a controller at most: a peer that skips packet
/// numbers makes every ACK look like one that overtook others
pub(super) const MAX_TOLD_EARLY: usize = 2048;

/// XRAY-PATCH 53: a packet acknowledged by an ACK that overtook others
#[derive(Copy, Clone)]
pub(super) struct ToldEarly {
    /// When it was sent, unless it overtook others itself
    pub(super) sent_in_order: Option<Instant>,
    pub(super) told_by: u64,
    pub(super) size: u64,
}

#[derive(Copy, Clone, Default)]
pub(super) struct Late {
    /// How long the packet took to be answered
    pub(super) took: Duration,
    /// How much later the packet was sent that overtook it
    pub(super) overtaken_by: Duration,
}

impl Late {
    fn max(self, other: Self) -> Self {
        Self {
            took: self.took.max(other.took),
            overtaken_by: self.overtaken_by.max(other.overtaken_by),
        }
    }
}

impl Reordering {
    const PERIOD: Duration = Duration::from_secs(10);

    pub(super) fn is_seen(&self) -> bool {
        self.seen.iter().any(Option::is_some)
    }

    pub(super) fn most(&self) -> Late {
        let [present, before] = self.seen.map(Option::unwrap_or_default);
        present.max(before)
    }

    fn see(&mut self, now: Instant, late: Late) {
        self.since.get_or_insert(now);
        self.seen[0] = Some(late.max(self.seen[0].unwrap_or_default()));
    }

    pub(super) fn forget(&mut self, now: Instant) {
        let Some(since) = self.since else { return };
        let periods = now.saturating_duration_since(since).as_secs() / Self::PERIOD.as_secs();
        if periods > 0 {
            self.seen = [None, self.seen[0].filter(|_| periods == 1)];
            self.since = self.is_seen().then_some(now);
        }
    }

    /// XRAY-PATCH 53: a packet that overtook others with none on their way before it cannot be told
    /// from a path that has become shorter, but two in a row can
    pub(super) fn confirmed(&mut self, rtt: Duration) -> Duration {
        let rtt = rtt.max(mem::replace(&mut self.last, rtt));
        self.least_in_order = Some(self.least_in_order.map_or(rtt, |least| least.min(rtt)));
        rtt
    }
}

/// RTT estimation for a particular network path
#[derive(Copy, Clone)]
pub struct RttEstimator {
    /// The most recent RTT measurement made when receiving an ack for a previously unacked packet
    latest: Duration,
    /// The smoothed RTT of the connection, computed as described in RFC6298
    smoothed: Option<Duration>,
    /// The RTT variance, computed as described in RFC6298
    var: Duration,
    /// The minimum RTT seen in the connection, ignoring ack delay.
    min: Duration,
}

impl RttEstimator {
    pub(crate) fn new(initial_rtt: Duration) -> Self {
        Self {
            latest: initial_rtt,
            smoothed: None,
            var: initial_rtt / 2,
            min: initial_rtt,
        }
    }

    /// The current best RTT estimation.
    pub fn get(&self) -> Duration {
        self.smoothed.unwrap_or(self.latest)
    }

    /// Conservative estimate of RTT
    ///
    /// Takes the maximum of smoothed and latest RTT, as recommended
    /// in 6.1.2 of the recovery spec (draft 29).
    pub fn conservative(&self) -> Duration {
        self.get().max(self.latest)
    }

    /// Minimum RTT registered so far for this estimator.
    pub fn min(&self) -> Duration {
        self.min
    }

    // PTO computed as described in RFC9002#6.2.1; XRAY-PATCH §16: before an
    // RTT sample twice the initial RTT, like quic-go (RFC 9002: three times)
    pub(crate) fn pto_base(&self) -> Duration {
        match self.smoothed {
            None => 2 * self.latest,
            Some(smoothed) => smoothed + cmp::max(4 * self.var, TIMER_GRANULARITY),
        }
    }

    pub(super) fn restart_with(&mut self, rtt: Duration) {
        self.update(Duration::ZERO, rtt);
        self.smoothed = Some(rtt);
        self.min = rtt;
    }

    pub(crate) fn update(&mut self, ack_delay: Duration, rtt: Duration) {
        self.latest = rtt;
        // min_rtt ignores ack delay.
        self.min = cmp::min(self.min, self.latest);
        // Based on RFC6298.
        if let Some(smoothed) = self.smoothed {
            let adjusted_rtt = if self.min + ack_delay <= self.latest {
                self.latest - ack_delay
            } else {
                self.latest
            };
            let var_sample = smoothed.abs_diff(adjusted_rtt);
            self.var = (3 * self.var + var_sample) / 4;
            self.smoothed = Some((7 * smoothed + adjusted_rtt) / 8);
        } else {
            self.smoothed = Some(self.latest);
            self.var = self.latest / 2;
            self.min = self.latest;
        }
    }
}

#[derive(Default)]
pub(crate) struct PathResponses {
    pending: Vec<PathResponse>,
}

impl PathResponses {
    pub(crate) fn push(&mut self, packet: u64, token: u64, remote: SocketAddr, received: usize) {
        /// Arbitrary permissive limit to prevent abuse
        const MAX_PATH_RESPONSES: usize = 16;
        let response = PathResponse {
            packet,
            token,
            remote,
            received,
        };
        let existing = self.pending.iter_mut().find(|x| x.remote == remote);
        if let Some(existing) = existing {
            // Update a queued response
            if existing.packet <= packet {
                *existing = response;
            }
            return;
        }
        if self.pending.len() < MAX_PATH_RESPONSES {
            self.pending.push(response);
        } else {
            // We don't expect to ever hit this with well-behaved peers, so we don't bother dropping
            // older challenges.
            trace!("ignoring excessive PATH_CHALLENGE");
        }
    }

    pub(crate) fn pop_off_path(&mut self, remote: SocketAddr) -> Option<PathResponse> {
        let response = *self.pending.last()?;
        if response.remote == remote {
            // We don't bother searching further because we expect that the on-path response will
            // get drained in the immediate future by a call to `pop_on_path`
            return None;
        }
        self.pending.pop();
        Some(response)
    }

    pub(crate) fn pop_on_path(&mut self, remote: SocketAddr) -> Option<u64> {
        let response = *self.pending.last()?;
        if response.remote != remote {
            // We don't bother searching further because we expect that the off-path response will
            // get drained in the immediate future by a call to `pop_off_path`
            return None;
        }
        self.pending.pop();
        Some(response.token)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }
}

#[derive(Copy, Clone)]
pub(crate) struct PathResponse {
    /// The packet number the corresponding PATH_CHALLENGE was received in
    packet: u64,
    pub(super) token: u64,
    /// The address the corresponding PATH_CHALLENGE was received from
    pub(super) remote: SocketAddr,
    received: usize,
}

impl PathResponse {
    pub(super) fn may_be_expanded_to(&self, size: u16) -> bool {
        usize::from(size) <= 3 * self.received
    }
}

/// Summary statistics of packets that have been sent on a particular path, but which have not yet
/// been acked or deemed lost
pub(super) struct InFlight {
    /// Sum of the sizes of all sent packets considered "in flight" by congestion control
    ///
    /// The size does not include IP or UDP overhead. Packets only containing ACK frames do not
    /// count towards this to ensure congestion control does not impede congestion feedback.
    pub(super) bytes: u64,
    /// Number of packets in flight containing frames other than ACK and PADDING
    ///
    /// This can be 0 even when bytes is not 0 because PADDING frames cause a packet to be
    /// considered "in flight" by congestion control. However, if this is nonzero, bytes will always
    /// also be nonzero.
    pub(super) ack_eliciting: u64,
}

impl InFlight {
    fn new() -> Self {
        Self {
            bytes: 0,
            ack_eliciting: 0,
        }
    }

    fn insert(&mut self, packet: &SentPacket) {
        self.bytes += u64::from(packet.size);
        self.ack_eliciting += u64::from(packet.ack_eliciting);
    }

    /// Update counters to account for a packet becoming acknowledged, lost, or abandoned
    fn remove(&mut self, packet: &SentPacket) {
        self.bytes -= u64::from(packet.size);
        self.ack_eliciting -= u64::from(packet.ack_eliciting);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// XRAY-PATCH §16: quic-go's PTO is twice the initial RTT before a sample.
    #[test]
    fn pto_before_a_sample_is_twice_the_initial_rtt() {
        let mut rtt = RttEstimator::new(Duration::from_millis(100));
        assert_eq!(rtt.pto_base(), Duration::from_millis(200));
        rtt.update(Duration::ZERO, Duration::from_millis(100));
        assert_eq!(rtt.pto_base(), Duration::from_millis(300));
    }

    #[test]
    fn reset_refreshes_pacer_budget() {
        let now = Instant::now();
        let config = TransportConfig::default();
        let remote = "203.0.113.1:4433".parse().unwrap();
        let mut path = PathData::new(remote, true, None, 0, now, &config);
        let mtu = path.current_mtu();
        let window = path.congestion.window();

        for _ in 0..1000 {
            if path
                .pacing
                .delay(path.rtt.get(), mtu.into(), mtu, window, None, now)
                .is_some()
            {
                break;
            }
            path.pacing.on_transmit(now, mtu);
        }
        assert!(
            path.pacing
                .delay(path.rtt.get(), mtu.into(), mtu, window, None, now)
                .is_some()
        );

        path.reset(now, &config);

        assert_eq!(
            path.pacing.delay(
                path.rtt.get(),
                path.current_mtu().into(),
                path.current_mtu(),
                path.congestion.window(),
                None,
                now
            ),
            None
        );
    }
}
