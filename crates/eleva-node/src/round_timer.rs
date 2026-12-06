//! Tendermint round driver: per-step timeouts armed on step entry (audit finding #9).
//!
//! The validator loop used to call `on_timeout` on a fixed ticker, regardless of when the current
//! step was entered and of the round number. A step entered just before a tick timed out almost
//! immediately, the proposer only proposed on its own tick, and timeouts never grew, so after a
//! period of asynchrony the validators could keep timing out of every round (no liveness).
//!
//! [`RoundDriver`] arms a timer whenever `(height, round, step)` changes, with
//! `timeout = base + round × delta` per step (as in Tendermint), proposes as soon as the local
//! validator is the round proposer (after a `commit_wait` pause at a new height, which sets the
//! block cadence), and never fires twice for the same unchanged step without a full new timeout.

use eleva_consensus::BftStep;
use std::time::{Duration, Instant};

/// Upper bound for any single step timeout.
pub const MAX_STEP_TIMEOUT: Duration = Duration::from_secs(300);

/// Per-step Tendermint timeouts: `timeout(step, round) = base + round × delta` (capped at
/// [`MAX_STEP_TIMEOUT`]), plus the pause after a commit before the next height's proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutConfig {
    pub propose_base: Duration,
    pub propose_delta: Duration,
    pub prevote_base: Duration,
    pub prevote_delta: Duration,
    pub precommit_base: Duration,
    pub precommit_delta: Duration,
    /// Pause between committing a block and proposing at the next height (block cadence).
    pub commit_wait: Duration,
}

impl TimeoutConfig {
    /// Tendermint/CometBFT default step timeouts (propose 3 s + 0.5 s/round, prevote and
    /// precommit 1 s + 0.5 s/round) with `commit_wait` as the block cadence.
    pub const fn with_commit_wait(commit_wait: Duration) -> Self {
        Self {
            propose_base: Duration::from_millis(3_000),
            propose_delta: Duration::from_millis(500),
            prevote_base: Duration::from_millis(1_000),
            prevote_delta: Duration::from_millis(500),
            precommit_base: Duration::from_millis(1_000),
            precommit_delta: Duration::from_millis(500),
            commit_wait,
        }
    }

    /// Timeout of `step` in `round`: `base + round × delta`, capped at [`MAX_STEP_TIMEOUT`].
    pub fn timeout(&self, step: BftStep, round: u32) -> Duration {
        let (base, delta) = match step {
            BftStep::Propose => (self.propose_base, self.propose_delta),
            BftStep::Prevote => (self.prevote_base, self.prevote_delta),
            BftStep::Precommit => (self.precommit_base, self.precommit_delta),
        };
        delta
            .checked_mul(round)
            .and_then(|d| d.checked_add(base))
            .unwrap_or(MAX_STEP_TIMEOUT)
            .min(MAX_STEP_TIMEOUT)
    }
}

/// What the validator loop should do now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverAction {
    /// Nothing is due; sleep until [`RoundDriver::next_wakeup`].
    Wait,
    /// The local validator is the proposer of `round` and should propose (`start_round`).
    Propose { round: u32 },
    /// The current step's timeout expired (`on_timeout`).
    Timeout,
}

/// Drives Tendermint rounds from per-step timers (see the module docs).
#[derive(Debug)]
pub struct RoundDriver {
    cfg: TimeoutConfig,
    current: Option<(u64, u32, BftStep)>,
    step_deadline: Instant,
    propose_at: Instant,
    proposed: Option<(u64, u32)>,
    not_before: Option<Instant>,
    held: bool,
}

impl RoundDriver {
    pub fn new(cfg: TimeoutConfig, now: Instant) -> Self {
        Self {
            cfg,
            current: None,
            step_deadline: now,
            propose_at: now,
            proposed: None,
            not_before: None,
            held: false,
        }
    }

    pub const fn config(&self) -> &TimeoutConfig {
        &self.cfg
    }

    /// Records the engine's current `(height, round, step)`; (re-)arms the step timer if it
    /// changed. Call after every interaction with the engine.
    pub fn observe(&mut self, height: u64, round: u32, step: BftStep, now: Instant) {
        if self.current == Some((height, round, step)) {
            return;
        }
        let new_height = self.current.is_none_or(|(h, _, _)| h != height);
        let new_round = new_height || self.current.is_some_and(|(_, r, _)| r != round);
        let mut timeout = self.cfg.timeout(step, round);
        if new_height {
            // Wait `commit_wait` before proposing at a new height (block cadence); the propose
            // timeout of the other validators starts after the same pause.
            self.propose_at = now + self.cfg.commit_wait;
            if step == BftStep::Propose {
                timeout += self.cfg.commit_wait;
            }
        } else if new_round {
            // Later rounds: propose immediately.
            self.propose_at = now;
        }
        self.step_deadline = now + timeout;
        self.current = Some((height, round, step));
    }

    /// Decides the next action for the engine state `(height, round, step)` at `now`.
    pub fn poll(
        &mut self,
        height: u64,
        round: u32,
        step: BftStep,
        is_proposer: bool,
        now: Instant,
    ) -> DriverAction {
        self.observe(height, round, step, now);
        if self.not_before.is_some_and(|t| now < t) {
            return DriverAction::Wait;
        }
        if self.held {
            // Nothing could progress while held: the current step gets a full timeout from now.
            self.held = false;
            self.step_deadline = self.step_deadline.max(now + self.cfg.timeout(step, round));
        }
        if step == BftStep::Propose && is_proposer && self.proposed != Some((height, round)) {
            if now >= self.propose_at {
                self.proposed = Some((height, round));
                return DriverAction::Propose { round };
            }
            return DriverAction::Wait;
        }
        if now >= self.step_deadline {
            // Re-arm: an unchanged step only times out again after another full timeout.
            self.step_deadline = now + self.cfg.timeout(step, round);
            return DriverAction::Timeout;
        }
        DriverAction::Wait
    }

    /// Holds the driver (no proposal, no timeout) until at least `t`, e.g. while too few peers
    /// are connected for a quorum. When it resumes, the current step's timer restarts, so a
    /// validator that just regained its peers does not immediately time out of the step.
    pub fn hold_until(&mut self, t: Instant) {
        self.not_before = Some(t);
        self.held = true;
    }

    /// When the loop should wake up next to call [`Self::poll`].
    pub fn next_wakeup(&self, is_proposer: bool) -> Instant {
        let mut at = self.step_deadline;
        if let Some((h, r, BftStep::Propose)) = self.current
            && is_proposer
            && self.proposed != Some((h, r))
        {
            at = at.min(self.propose_at);
        }
        match self.not_before {
            Some(t) => at.max(t),
            None => at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn cfg() -> TimeoutConfig {
        TimeoutConfig::with_commit_wait(MS(2_000))
    }

    #[test]
    fn timeouts_grow_linearly_with_the_round_and_are_capped() {
        let c = cfg();
        assert_eq!(c.timeout(BftStep::Propose, 0), MS(3_000));
        assert_eq!(c.timeout(BftStep::Propose, 4), MS(5_000));
        assert_eq!(c.timeout(BftStep::Prevote, 2), MS(2_000));
        assert_eq!(c.timeout(BftStep::Precommit, 10), MS(6_000));
        assert_eq!(c.timeout(BftStep::Precommit, u32::MAX), MAX_STEP_TIMEOUT);
    }

    #[test]
    fn step_timer_is_armed_on_step_entry_not_on_a_fixed_tick() {
        let t0 = Instant::now();
        let mut d = RoundDriver::new(cfg(), t0);
        d.observe(5, 0, BftStep::Propose, t0);
        // Prevote entered at t0 + 2.9 s: its 1 s timeout runs from there.
        let entered = t0 + MS(2_900);
        assert_eq!(
            d.poll(5, 0, BftStep::Prevote, false, entered),
            DriverAction::Wait
        );
        assert_eq!(
            d.poll(5, 0, BftStep::Prevote, false, entered + MS(999)),
            DriverAction::Wait
        );
        assert_eq!(
            d.poll(5, 0, BftStep::Prevote, false, entered + MS(1_000)),
            DriverAction::Timeout
        );
        // Unchanged step: no second timeout until another full period has passed.
        assert_eq!(
            d.poll(5, 0, BftStep::Prevote, false, entered + MS(1_500)),
            DriverAction::Wait
        );
        // Entering Precommit re-arms from the entry time.
        let pc = entered + MS(1_200);
        assert_eq!(
            d.poll(5, 0, BftStep::Precommit, false, pc),
            DriverAction::Wait
        );
        assert_eq!(d.next_wakeup(false), pc + MS(1_000));
    }

    #[test]
    fn non_proposer_waits_commit_wait_plus_propose_timeout_and_later_rounds_wait_longer() {
        let t0 = Instant::now();
        let mut d = RoundDriver::new(cfg(), t0);
        assert_eq!(
            d.poll(7, 0, BftStep::Propose, false, t0),
            DriverAction::Wait
        );
        assert_eq!(d.next_wakeup(false), t0 + MS(5_000));
        assert_eq!(
            d.poll(7, 0, BftStep::Propose, false, t0 + MS(4_999)),
            DriverAction::Wait
        );
        assert_eq!(
            d.poll(7, 0, BftStep::Propose, false, t0 + MS(5_000)),
            DriverAction::Timeout
        );
        // Round 3 at the same height: propose timeout 3 s + 3 × 0.5 s, no commit wait.
        let t1 = t0 + MS(20_000);
        assert_eq!(
            d.poll(7, 3, BftStep::Propose, false, t1),
            DriverAction::Wait
        );
        assert_eq!(d.next_wakeup(false), t1 + MS(4_500));
    }

    #[test]
    fn proposer_proposes_once_after_commit_wait_and_immediately_in_later_rounds() {
        let t0 = Instant::now();
        let mut d = RoundDriver::new(cfg(), t0);
        assert_eq!(d.poll(9, 0, BftStep::Propose, true, t0), DriverAction::Wait);
        assert_eq!(d.next_wakeup(true), t0 + MS(2_000));
        assert_eq!(
            d.poll(9, 0, BftStep::Propose, true, t0 + MS(2_000)),
            DriverAction::Propose { round: 0 }
        );
        // Never twice for the same (height, round), even if still in Propose.
        assert_ne!(
            d.poll(9, 0, BftStep::Propose, true, t0 + MS(2_001)),
            DriverAction::Propose { round: 0 }
        );
        // New round at the same height: propose right away.
        let t1 = t0 + MS(9_000);
        assert_eq!(
            d.poll(9, 1, BftStep::Propose, true, t1),
            DriverAction::Propose { round: 1 }
        );
        // New height: commit wait again.
        let t2 = t1 + MS(1_000);
        assert_eq!(
            d.poll(10, 0, BftStep::Propose, true, t2),
            DriverAction::Wait
        );
        assert_eq!(
            d.poll(10, 0, BftStep::Propose, true, t2 + MS(2_000)),
            DriverAction::Propose { round: 0 }
        );
    }

    #[test]
    fn held_driver_does_not_act_and_restarts_the_step_timer_on_resume() {
        let t0 = Instant::now();
        let mut d = RoundDriver::new(cfg(), t0);
        d.observe(1, 0, BftStep::Prevote, t0);
        d.hold_until(t0 + MS(10_000));
        assert_eq!(
            d.poll(1, 0, BftStep::Prevote, false, t0 + MS(5_000)),
            DriverAction::Wait
        );
        assert_eq!(d.next_wakeup(false), t0 + MS(10_000));
        // Resumes at t0 + 10 s: the 1 s prevote timeout restarts instead of firing at once.
        let resumed = t0 + MS(10_000);
        assert_eq!(
            d.poll(1, 0, BftStep::Prevote, false, resumed),
            DriverAction::Wait
        );
        assert_eq!(d.next_wakeup(false), resumed + MS(1_000));
        assert_eq!(
            d.poll(1, 0, BftStep::Prevote, false, resumed + MS(1_000)),
            DriverAction::Timeout
        );

        // A held proposer proposes as soon as it resumes.
        let mut p = RoundDriver::new(cfg(), t0);
        p.observe(2, 1, BftStep::Propose, t0);
        p.hold_until(t0 + MS(3_000));
        assert_eq!(
            p.poll(2, 1, BftStep::Propose, true, t0 + MS(1)),
            DriverAction::Wait
        );
        assert_eq!(p.next_wakeup(true), t0 + MS(3_000));
        assert_eq!(
            p.poll(2, 1, BftStep::Propose, true, t0 + MS(3_000)),
            DriverAction::Propose { round: 1 }
        );
    }
}
