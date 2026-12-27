use super::{
    Connection, Event, MAX_PTO, MIN_INITIAL_SIZE, RttEstimator, SpaceId, Transmit,
    packet_builder::PacketBuilder, timer::Timer,
};
use crate::{ConnectionEvent, Instant, coding::BufMutExt, frame};
use rand::RngExt;
use std::{mem, time::Duration};
use tracing::trace;

const DEGRADED_AFTER_PTOS: u32 = 4;
const ASKS_PER_ADDRESS: u32 = 3;
const MAX_BACKOFF_EXPONENT: u32 = 8;
const MAX_LONE_ACKS: u32 = 4;
const MOVES_IN_A_ROW: u32 = 4;
const PAUSE_PER_MOVE: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
pub(super) struct Moves {
    forgotten_at: Option<Instant>,
}

impl Moves {
    fn allow_another(&self, now: Instant) -> bool {
        self.forgotten_at
            .is_none_or(|at| at <= now + PAUSE_PER_MOVE * (MOVES_IN_A_ROW - 1))
    }

    fn count(&mut self, now: Instant) {
        let earlier = self.forgotten_at.map_or(now, |at| at.max(now));
        self.forgotten_at = Some(earlier + PAUSE_PER_MOVE);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathWatch {
    Off,
    Alive { waits: u32 },
    Degraded { waits: u32 },
    Probing(Probe),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Probe {
    queued: bool,
    response: Option<u64>,
    answered: bool,
    round: u32,
    asked: [Option<(u64, Instant)>; ASKS_PER_ADDRESS as usize],
    rtt: Option<Duration>,
}

impl Connection {
    /// Watch whether the peer acknowledges what this client sends, once it has authenticated
    /// ([`Self::set_max_pto`])
    ///
    /// An [`Event::PathWatched`] tells that [`Self::take_path_degraded`] changed.
    pub fn watch_path(&mut self) {
        if self.path_watch == PathWatch::Off {
            self.path_watch = PathWatch::Alive { waits: 0 };
        }
    }

    /// Whether nothing was acknowledged for so long that another path is worth a probe
    ///
    /// True once, and again after twice the time if [`Self::probe_new_path`] does not follow.
    pub fn take_path_degraded(&mut self, now: Instant) -> bool {
        let PathWatch::Degraded { waits } = self.path_watch else {
            return false;
        };
        self.path_watch = PathWatch::Alive { waits: waits + 1 };
        self.expect_progress(now, waits + 1);
        true
    }

    /// Ask the peer over a new local address with PATH_CHALLENGE, and over the current one
    ///
    /// The challenges, and the answers to those of the peer, come from
    /// [`Self::poll_new_path_transmit`]. The connection moves to the new address
    /// ([`Self::take_moved`]) if the peer answers there and not on the current path. If it answers on
    /// neither, [`Self::take_path_degraded`] asks for another address.
    pub fn probe_new_path(&mut self, now: Instant) {
        if matches!(self.path_watch, PathWatch::Off | PathWatch::Probing(_)) {
            return;
        }
        let round = match self.path_watch {
            PathWatch::Alive { waits } => waits.saturating_sub(1),
            _ => 0,
        };
        let unanswered = self.rem_cids.start_probe();
        self.retire_probe_cid(unanswered);
        self.ask_over_both(now, round);
    }

    fn retire_probe_cid(&mut self, unanswered: Option<u64>) {
        self.spaces[SpaceId::Data]
            .pending
            .retire_cids
            .extend(unanswered);
    }

    fn ask_over_both(&mut self, now: Instant, round: u32) {
        self.allow_probe();
        let asked = match self.path_watch {
            PathWatch::Probing(probe) => probe.asked,
            _ => Default::default(),
        };
        self.path_watch = PathWatch::Probing(Probe {
            queued: true,
            response: None,
            answered: false,
            round,
            asked,
            rtt: None,
        });
        self.wake_path_watch(now, 1, round);
    }

    fn knows_its_peer(&self) -> bool {
        self.max_pto < MAX_PTO
    }

    fn may_leave_path(&self, now: Instant) -> bool {
        self.knows_its_peer()
            && self.moves.allow_another(now)
            && !self.peer_params.disable_active_migration
    }

    pub(super) fn on_path_watch_timeout(&mut self, now: Instant) {
        match self.path_watch {
            PathWatch::Alive { waits } if self.may_leave_path(now) => {
                self.ask_for_another_address(waits);
            }
            PathWatch::Probing(probe) if probe.answered => {
                trace!("the peer answers over the new path alone");
                self.moves.count(now);
                self.moved = true;
                if let Some(rtt) = probe.rtt {
                    self.path.rtt = RttEstimator::measured(rtt);
                }
                let next = self.rem_cids.switch_to_probe();
                self.speak_from_new_address(next);
            }
            PathWatch::Probing(Probe { round, .. }) if (round + 1) % ASKS_PER_ADDRESS == 0 => {
                self.ask_for_another_address(round + 1);
            }
            PathWatch::Probing(probe) => self.ask_over_both(now, probe.round + 1),
            _ => {}
        }
    }

    fn ask_for_another_address(&mut self, waits: u32) {
        self.path_watch = PathWatch::Degraded { waits };
        self.events.push_back(Event::PathWatched);
    }

    pub(super) fn watch_sent(&mut self, now: Instant) {
        if matches!(self.path_watch, PathWatch::Alive { .. })
            && self.timers.get(Timer::PathWatch).is_none()
            && self.may_leave_path(now)
        {
            self.expect_progress(now, 0);
        }
    }

    pub(super) fn ask_for_an_ack(&mut self) {
        let knows_its_peer = self.knows_its_peer();
        let space = &mut self.spaces[SpaceId::Data];
        if self.path_watch != PathWatch::Off
            && knows_its_peer
            && self.lone_acks >= MAX_LONE_ACKS
            && self.path.in_flight.ack_eliciting == 0
            && space.pending_acks.can_send()
        {
            space.ping_pending = true;
        }
    }

    pub(super) fn watch_acked(&mut self, now: Instant) {
        match self.path_watch {
            PathWatch::Off => return,
            PathWatch::Probing(_) | PathWatch::Degraded { .. } if self.over_new_path => return,
            _ => {
                let unanswered = self.rem_cids.drop_probe();
                self.retire_probe_cid(unanswered);
            }
        }
        self.restart_path_watch();
        if self.path.in_flight.ack_eliciting != 0 && self.may_leave_path(now) {
            self.expect_progress(now, 0);
        }
    }

    pub(super) fn restart_path_watch(&mut self) {
        self.timers.stop(Timer::PathWatch);
        if self.path_watch != PathWatch::Off {
            self.path_watch = PathWatch::Alive { waits: 0 };
        }
    }

    fn expect_progress(&mut self, now: Instant, waits: u32) {
        self.wake_path_watch(now, DEGRADED_AFTER_PTOS, waits);
    }

    fn wake_path_watch(&mut self, now: Instant, ptos: u32, doublings: u32) {
        let pause = self.pto(SpaceId::Data) * ptos * 2u32.pow(doublings.min(MAX_BACKOFF_EXPONENT));
        self.timers.set(Timer::PathWatch, now + pause);
    }

    pub(super) fn answer_over_new_path(&mut self, challenge: u64) -> bool {
        match &mut self.path_watch {
            PathWatch::Probing(probe) if self.over_new_path => {
                probe.response = Some(challenge);
                true
            }
            _ => false,
        }
    }

    pub(super) fn on_heard_over_new_path(&mut self, now: Instant) {
        let old_path_has_time = self.pto(SpaceId::Data) - self.path.rtt.get();
        if let PathWatch::Probing(probe) = &mut self.path_watch {
            if !mem::replace(&mut probe.answered, true) {
                self.timers.set(Timer::PathWatch, now + old_path_has_time);
            }
        }
    }

    pub(super) fn measure_new_path(&mut self, now: Instant, response: u64) {
        if let PathWatch::Probing(probe) = &mut self.path_watch {
            probe.rtt = (probe.asked.into_iter().flatten())
                .find(|&(challenge, _)| challenge == response)
                .map(|(_, at)| now.saturating_duration_since(at));
        }
    }

    /// Whether the connection moved to the address [`Self::probe_new_path`] asks from, true once
    #[must_use]
    pub fn take_moved(&mut self) -> bool {
        mem::take(&mut self.moved)
    }

    /// [`handle_event()`] for a datagram that came to the address [`probe_new_path()`] asks from
    ///
    /// [`handle_event()`]: Self::handle_event
    /// [`probe_new_path()`]: Self::probe_new_path
    pub fn handle_event_over_new_path(&mut self, event: ConnectionEvent) {
        self.over_new_path = true;
        self.handle_event(event);
        self.over_new_path = false;
    }

    /// Returns a datagram to send from the new local address, written to `buf`
    #[must_use]
    pub fn poll_new_path_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        let PathWatch::Probing(probe) = &mut self.path_watch else {
            return None;
        };
        let (frame, token) = match mem::take(&mut probe.queued) {
            true => (frame::FrameType::PATH_CHALLENGE, self.rng.random()),
            false => (frame::FrameType::PATH_RESPONSE, probe.response.take()?),
        };
        if frame == frame::FrameType::PATH_CHALLENGE {
            probe.asked[(probe.round % ASKS_PER_ADDRESS) as usize] = Some((token, now));
        }
        let cid = self.rem_cids.probe();
        let size = match self.config.client_shape.is_chrome() {
            true => self.config.get_initial_mtu(),
            false => MIN_INITIAL_SIZE,
        };
        buf.reserve(size.into());
        let capacity = buf.capacity();
        let mut builder =
            PacketBuilder::new(now, SpaceId::Data, cid, buf, capacity, 0, false, self)?;
        buf.write(frame);
        buf.write(token);
        match frame {
            frame::FrameType::PATH_CHALLENGE => self.stats.frame_tx.path_challenge += 1,
            _ => self.stats.frame_tx.path_response += 1,
        }
        builder.pad_to(size);
        builder.finish(self, now, buf);
        self.stats.udp_tx.on_sent(1, buf.len());
        Some(Transmit {
            destination: self.path.remote,
            size: buf.len(),
            ecn: None,
            segment_size: None,
            src_ip: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn lose_spare_cids(&mut self) {
        self.rem_cids.start_probe();
        while self.rem_cids.drop_probe().is_some() {
            self.rem_cids.start_probe();
        }
    }

    #[cfg(test)]
    pub(crate) fn bare_path_challenge(&mut self, now: Instant) -> Vec<u8> {
        let mut buf = Vec::with_capacity(MIN_INITIAL_SIZE.into());
        let (cid, capacity) = (self.rem_cids.active(), buf.capacity());
        let builder =
            PacketBuilder::new(now, SpaceId::Data, cid, &mut buf, capacity, 0, false, self)
                .unwrap();
        buf.write(frame::FrameType::PATH_CHALLENGE);
        buf.write(self.rng.random::<u64>());
        builder.finish(self, now, &mut buf);
        buf
    }
}
