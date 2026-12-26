use super::{
    Connection, Event, MIN_INITIAL_SIZE, SpaceId, Transmit, packet_builder::PacketBuilder,
    timer::Timer,
};
use crate::{Instant, coding::BufMutExt, frame};
use rand::RngExt;
use std::mem;

const DEGRADED_AFTER_PTOS: u32 = 4;
const MAX_BACKOFF_EXPONENT: u32 = 8;
const MAX_LONE_ACKS: u32 = 19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PathWatch {
    Off,
    Alive { waits: u32 },
    Degraded { waits: u32 },
    Probing(Probe),
    Answered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Probe {
    token: u64,
    queued: bool,
    answered: bool,
    asked: Instant,
    round: u32,
}

impl Connection {
    /// Watch whether the peer acknowledges what this client sends
    ///
    /// An [`Event::PathWatched`] tells that [`Self::take_path_degraded`] or
    /// [`Self::new_path_answered`] changed.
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
    /// The challenges come from [`Self::poll_new_path_transmit`].
    pub fn probe_new_path(&mut self, now: Instant) {
        if !matches!(self.path_watch, PathWatch::Off | PathWatch::Probing(_)) {
            self.ask_over_both(now, 0);
        }
    }

    /// Whether the peer answered over the new path alone, `None` while that is not known
    pub fn new_path_answered(&self) -> Option<bool> {
        match self.path_watch {
            PathWatch::Probing(_) => None,
            watch => Some(watch == PathWatch::Answered),
        }
    }

    fn ask_over_both(&mut self, now: Instant, round: u32) {
        self.ping();
        self.allow_probe();
        self.path_watch = PathWatch::Probing(Probe {
            token: self.rng.random(),
            queued: true,
            answered: false,
            asked: now,
            round,
        });
        self.wake_path_watch(now, 1, round);
    }

    fn may_leave_path(&self) -> bool {
        self.side.is_client()
            && self.state.is_established()
            && self.spaces[SpaceId::Handshake].crypto.is_none()
            && !self.peer_params.disable_active_migration
            && self.rem_cids.spare().is_some()
    }

    pub(super) fn on_path_watch_timeout(&mut self, now: Instant) {
        self.path_watch = match self.path_watch {
            PathWatch::Alive { waits } if self.may_leave_path() => PathWatch::Degraded { waits },
            PathWatch::Probing(probe) if probe.answered => PathWatch::Answered,
            PathWatch::Probing(probe) => return self.ask_over_both(now, probe.round + 1),
            _ => return,
        };
        self.events.push_back(Event::PathWatched);
    }

    pub(super) fn watch_sent(&mut self, now: Instant) {
        if matches!(self.path_watch, PathWatch::Alive { .. })
            && self.timers.get(Timer::PathWatch).is_none()
            && self.may_leave_path()
        {
            self.expect_progress(now, 0);
        }
    }

    pub(super) fn ask_for_an_ack(&mut self) {
        let space = &mut self.spaces[SpaceId::Data];
        if self.path_watch != PathWatch::Off
            && self.lone_acks >= MAX_LONE_ACKS
            && self.path.in_flight.ack_eliciting == 0
            && space.pending_acks.can_send()
        {
            space.ping_pending = true;
        }
    }

    pub(super) fn watch_acked(&mut self, now: Instant) {
        if self.path_watch == PathWatch::Off {
            return;
        }
        self.restart_path_watch();
        if self.path.in_flight.ack_eliciting != 0 && self.may_leave_path() {
            self.expect_progress(now, 0);
        }
    }

    pub(super) fn restart_path_watch(&mut self) {
        self.timers.stop(Timer::PathWatch);
        match mem::replace(&mut self.path_watch, PathWatch::Alive { waits: 0 }) {
            PathWatch::Off => self.path_watch = PathWatch::Off,
            PathWatch::Alive { .. } => {}
            _ => self.events.push_back(Event::PathWatched),
        }
    }

    fn expect_progress(&mut self, now: Instant, waits: u32) {
        self.wake_path_watch(now, DEGRADED_AFTER_PTOS, waits);
    }

    fn wake_path_watch(&mut self, now: Instant, ptos: u32, doublings: u32) {
        let pause = self.pto(SpaceId::Data) * ptos * 2u32.pow(doublings.min(MAX_BACKOFF_EXPONENT));
        self.timers.set(Timer::PathWatch, now + pause);
    }

    pub(super) fn on_new_path_response(&mut self, now: Instant, token: u64) -> bool {
        let pto = self.pto(SpaceId::Data);
        let PathWatch::Probing(probe) = &mut self.path_watch else {
            return false;
        };
        if probe.token != token {
            return false;
        }
        probe.answered = true;
        let old_path_had_its_time = probe.asked + pto;
        self.timers
            .set(Timer::PathWatch, old_path_had_its_time.max(now));
        true
    }

    /// Returns a datagram to send from the new local address, written to `buf`
    #[must_use]
    pub fn poll_new_path_transmit(&mut self, now: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        let PathWatch::Probing(probe) = &mut self.path_watch else {
            return None;
        };
        if !probe.queued || !self.state.is_established() {
            return None;
        }
        probe.queued = false;
        let token = probe.token;
        let cid = self.rem_cids.spare()?;
        let size = match self.config.client_shape.is_chrome() {
            true => self.path.current_mtu(),
            false => MIN_INITIAL_SIZE,
        };
        buf.reserve(size.into());
        let capacity = buf.capacity();
        let mut builder =
            PacketBuilder::new(now, SpaceId::Data, cid, buf, capacity, 0, false, self)?;
        buf.write(frame::FrameType::PATH_CHALLENGE);
        buf.write(token);
        self.stats.frame_tx.path_challenge += 1;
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
}
