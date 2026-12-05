//! Audit finding #9: the validator loop used one fixed ticker for proposing and for every step
//! timeout. Steps entered just before a tick timed out almost at once, timeouts never grew with
//! the round, and the proposer only proposed on its own tick.
//!
//! These tests drive real `TendermintEngine`s purely through [`RoundDriver`] on a virtual clock
//! (the same calls the `elevad testnet` loop makes), with a fixed one-way message delay.

use eleva_consensus::{ConsensusMessage, TendermintEngine, ValidatorInfo, ValidatorSet};
use eleva_core::{DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_node::current_unix_ms;
use eleva_node::round_timer::{DriverAction, RoundDriver, TimeoutConfig};
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const MS: fn(u64) -> Duration = Duration::from_millis;

fn kp(b: u8) -> KeyPair {
    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[b; 32]).unwrap()
}

struct Outcome {
    commit_round: u32,
    elapsed: Duration,
    timeouts: usize,
}

/// Runs height 1 of a 4-validator chain (optionally without the round-0 proposer) where every
/// message takes `delay` to arrive. Returns `None` if nothing committed within `budget`.
fn run_height_one(
    cfg: TimeoutConfig,
    delay: Duration,
    round0_proposer_offline: bool,
    budget: Duration,
) -> Option<Outcome> {
    let raw = [kp(0x71), kp(0x72), kp(0x73), kp(0x74)];
    let set = ValidatorSet::new(
        raw.iter()
            .map(|k| ValidatorInfo::new(k.public_key().clone(), 1).unwrap())
            .collect(),
    )
    .unwrap();
    let g = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(kp(0x99).public_key()),
            amount: MAX_SUPPLY_ATOMIC,
            label: "treasury".into(),
        }],
    };
    let offline = set.proposer_for(1, 0).address;
    let tmp = tempfile::tempdir().unwrap();
    let mut engines: Vec<TendermintEngine<RedbLedgerStore>> = raw
        .iter()
        .filter(|k| !round0_proposer_offline || Address::from_public_key(k.public_key()) != offline)
        .enumerate()
        .map(|(i, k)| {
            let store =
                RedbLedgerStore::open_or_create(tmp.path().join(format!("v{i}.redb"))).unwrap();
            TendermintEngine::initialize_or_load(store, &g, set.clone(), k.clone()).unwrap()
        })
        .collect();

    let t0 = Instant::now();
    let mut now = t0;
    let mut drivers: Vec<RoundDriver> = engines.iter().map(|_| RoundDriver::new(cfg, t0)).collect();
    let is_proposer = |e: &TendermintEngine<RedbLedgerStore>| {
        e.validators().proposer_for(e.height(), e.round()).address == e.local_address()
    };
    // (deliver_at, recipient, message); constant delay keeps this ordered by delivery time.
    let mut in_flight: VecDeque<(Instant, usize, ConsensusMessage)> = VecDeque::new();
    let send = |q: &mut VecDeque<_>, from: usize, at: Instant, msgs: Vec<ConsensusMessage>| {
        for m in msgs {
            for to in 0..4 {
                if to != from {
                    q.push_back((at, to, m.clone()));
                }
            }
        }
    };
    let mut timeouts = 0usize;

    for _ in 0..100_000 {
        // Messages due now.
        while in_flight.front().is_some_and(|(at, _, _)| *at <= now) {
            let (_, to, msg) = in_flight.pop_front().unwrap();
            let Some(e) = engines.get_mut(to) else {
                continue; // offline validator
            };
            // Late messages for finished rounds/heights may be rejected; that is fine here.
            if let Ok(res) = e.on_message(msg) {
                send(&mut in_flight, to, now + delay, res.outbound);
            }
        }
        // Timers due now (exactly what the elevad loop does on wake-up).
        for (i, e) in engines.iter_mut().enumerate() {
            let action = drivers[i].poll(e.height(), e.round(), e.step(), is_proposer(e), now);
            let out = match action {
                DriverAction::Wait => vec![],
                DriverAction::Propose { round } => {
                    e.start_round(round, vec![], current_unix_ms()).unwrap()
                }
                DriverAction::Timeout => {
                    timeouts += 1;
                    e.on_timeout().unwrap()
                }
            };
            send(&mut in_flight, i, now + delay, out);
        }
        for (i, e) in engines.iter().enumerate() {
            drivers[i].observe(e.height(), e.round(), e.step(), now);
        }
        if engines.iter().all(|e| e.height() >= 2) {
            let tips: Vec<_> = engines
                .iter()
                .map(|e| e.store().get_tip_block().unwrap().hash().unwrap())
                .collect();
            assert!(tips.windows(2).all(|w| w[0] == w[1]), "safety violated");
            let qc = engines[0]
                .qc_for_height(1)
                .unwrap()
                .expect("QC for height 1");
            return Some(Outcome {
                commit_round: qc.round,
                elapsed: now - t0,
                timeouts,
            });
        }
        if now - t0 > budget {
            return None;
        }
        // Advance the virtual clock to the next timer or delivery.
        let next_timer = engines
            .iter()
            .enumerate()
            .map(|(i, e)| drivers[i].next_wakeup(is_proposer(e)))
            .min()
            .unwrap();
        now = match in_flight.front() {
            Some((at, _, _)) => next_timer.min(*at),
            None => next_timer,
        }
        .max(now);
    }
    panic!("simulation did not converge");
}

#[test]
fn offline_proposer_round_times_out_and_the_next_round_commits() {
    let cfg = TimeoutConfig::with_commit_wait(MS(1_000));
    let out = run_height_one(cfg, Duration::ZERO, true, Duration::from_secs(60))
        .expect("3 of 4 validators must commit without the round-0 proposer");
    assert!(out.commit_round >= 1, "round 0 had no proposer");
    assert!(
        out.timeouts >= 3,
        "every validator timed out of the empty round 0"
    );
    // Round 0: commit wait 1 s + propose timeout 3 s; round 1's proposer proposes immediately.
    assert!(
        out.elapsed >= MS(4_000) && out.elapsed < MS(10_000),
        "commit took {:?} of virtual time",
        out.elapsed
    );
}

#[test]
fn honest_validators_commit_in_round_zero_without_waiting_for_timeouts() {
    let cfg = TimeoutConfig::with_commit_wait(MS(1_000));
    let out = run_height_one(cfg, MS(50), false, Duration::from_secs(60)).unwrap();
    assert_eq!(out.commit_round, 0);
    assert_eq!(out.timeouts, 0);
    // Commit wait + proposal + prevotes + precommits: 1 s + 3 × 50 ms.
    assert_eq!(out.elapsed, MS(1_150));
}

#[test]
fn growing_timeouts_restore_liveness_when_messages_are_slower_than_the_base_timeouts() {
    // Every message takes 2.5 s, longer than the 1 s prevote/precommit base timeouts.
    let delay = MS(2_500);
    let budget = Duration::from_secs(600);

    // Fixed timeouts (the old behaviour: no growth with the round) never commit.
    let mut fixed = TimeoutConfig::with_commit_wait(MS(1_000));
    fixed.propose_delta = Duration::ZERO;
    fixed.prevote_delta = Duration::ZERO;
    fixed.precommit_delta = Duration::ZERO;
    assert!(
        run_height_one(fixed, delay, false, budget).is_none(),
        "with non-growing timeouts the validators time out of every round"
    );

    // base + round × delta eventually exceeds the network delay, and the chain commits.
    let growing = TimeoutConfig::with_commit_wait(MS(1_000));
    let out = run_height_one(growing, delay, false, budget)
        .expect("growing timeouts must eventually commit");
    assert!(out.commit_round >= 1, "round 0's timeouts are too short");
}
