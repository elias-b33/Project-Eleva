//! Requester-side block sync state machine for the Tendermint BFT testnet node.
//!
//! Before this module the node requested a single batch of at most 16 blocks when a peer first
//! connected and never asked again: a node more than one batch behind (or one that fell behind
//! after connecting) never caught up, oversized responses were silently lost, and status replies
//! from a different chain or genesis were trusted.
//!
//! [`BlockSync`] keeps one outstanding `GetBlocks` request at a time and:
//! - validates every `Status` against the local chain id and genesis hash (mismatching peers are
//!   reported as incompatible and never used for sync),
//! - keeps requesting the next batch until the best known peer tip is reached,
//! - halves the batch size on every failure (timeout, transport error, empty/invalid batch) down
//!   to a single block and grows it back on success,
//! - times out stuck requests,
//! - rate-limits status probes triggered by consensus traffic from higher heights.
//!
//! The node additionally polls every connected peer's status periodically.

use eleva_crypto::Hash384;
use eleva_network::{MAX_SYNC_BLOCKS_PER_REQUEST, PeerId, SyncRequest};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Interval at which the node asks every connected peer for its status.
pub const SYNC_STATUS_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// An outstanding `GetBlocks` request is abandoned (and the batch size halved) after this long.
pub const SYNC_REQUEST_TIMEOUT: Duration = Duration::from_secs(35);

/// Minimum spacing of status probes to one peer triggered by higher-height consensus traffic.
pub const SYNC_STATUS_TRIGGER_MIN_INTERVAL: Duration = Duration::from_secs(2);

/// Why a peer's status was not accepted for sync.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusRejection {
    ChainIdMismatch { expected: u64, actual: u64 },
    GenesisMismatch { expected: Hash384, actual: Hash384 },
}

#[derive(Debug, Clone, Copy)]
struct InFlight {
    peer: PeerId,
    from_height: u64,
    sent_at: Instant,
}

/// Requester-side sync state (see module docs).
#[derive(Debug)]
pub struct BlockSync {
    chain_id: u64,
    genesis_hash: Hash384,
    peer_tips: HashMap<PeerId, u64>,
    incompatible: HashSet<PeerId>,
    last_status_probe: HashMap<PeerId, Instant>,
    in_flight: Option<InFlight>,
    window: u32,
}

impl BlockSync {
    /// Creates sync state for the chain identified by `chain_id` and `genesis_hash`.
    pub fn new(chain_id: u64, genesis_hash: Hash384) -> Self {
        Self {
            chain_id,
            genesis_hash,
            peer_tips: HashMap::new(),
            incompatible: HashSet::new(),
            last_status_probe: HashMap::new(),
            in_flight: None,
            window: MAX_SYNC_BLOCKS_PER_REQUEST as u32,
        }
    }

    /// Current batch size (blocks per `GetBlocks`).
    pub const fn window(&self) -> u32 {
        self.window
    }

    /// Whether a `GetBlocks` request is outstanding.
    pub const fn is_requesting(&self) -> bool {
        self.in_flight.is_some()
    }

    /// Highest tip reported by a compatible peer.
    pub fn best_peer_tip(&self) -> Option<u64> {
        self.peer_tips.values().copied().max()
    }

    /// Whether `peer` reported a different chain or genesis.
    pub fn is_incompatible(&self, peer: &PeerId) -> bool {
        self.incompatible.contains(peer)
    }

    /// Forgets everything about a disconnected peer.
    pub fn on_peer_disconnected(
        &mut self,
        peer: &PeerId,
        local_tip: u64,
        now: Instant,
    ) -> Option<(PeerId, SyncRequest)> {
        self.peer_tips.remove(peer);
        self.last_status_probe.remove(peer);
        self.incompatible.remove(peer);
        if self.in_flight.is_some_and(|f| f.peer == *peer) {
            self.in_flight = None;
            self.shrink();
        }
        self.next_request(local_tip, now)
    }

    /// Handles a `Status` response. Returns the next `GetBlocks` request to send, if any.
    pub fn on_status(
        &mut self,
        peer: PeerId,
        chain_id: u64,
        genesis_hash: Hash384,
        tip_height: u64,
        local_tip: u64,
        now: Instant,
    ) -> Result<Option<(PeerId, SyncRequest)>, StatusRejection> {
        if chain_id != self.chain_id {
            self.mark_incompatible(peer);
            return Err(StatusRejection::ChainIdMismatch {
                expected: self.chain_id,
                actual: chain_id,
            });
        }
        if genesis_hash != self.genesis_hash {
            self.mark_incompatible(peer);
            return Err(StatusRejection::GenesisMismatch {
                expected: self.genesis_hash,
                actual: genesis_hash,
            });
        }
        self.peer_tips.insert(peer, tip_height);
        Ok(self.next_request(local_tip, now))
    }

    /// Handles a `Blocks` response from `peer` after the node applied `applied` of the returned
    /// blocks (`rejected` = a block failed verification). Returns the next request, if any.
    pub fn on_blocks(
        &mut self,
        peer: PeerId,
        applied: usize,
        rejected: bool,
        local_tip: u64,
        now: Instant,
    ) -> Option<(PeerId, SyncRequest)> {
        if self.in_flight.is_some_and(|f| f.peer == peer) {
            self.in_flight = None;
        }
        if applied == 0 || rejected {
            self.shrink();
            if applied == 0 {
                // The peer did not deliver what its status promised: stop trusting that tip
                // until it reports a new status.
                self.peer_tips.insert(peer, local_tip);
            }
        } else {
            self.grow();
        }
        self.next_request(local_tip, now)
    }

    /// Handles a failed outbound request (transport error, timeout, oversized response, ...).
    pub fn on_request_failed(
        &mut self,
        peer: PeerId,
        request: &SyncRequest,
        local_tip: u64,
        now: Instant,
    ) -> Option<(PeerId, SyncRequest)> {
        if let SyncRequest::GetBlocks { from_height, .. } = request
            && self
                .in_flight
                .is_some_and(|f| f.peer == peer && f.from_height == *from_height)
        {
            self.in_flight = None;
            self.shrink();
        }
        self.next_request(local_tip, now)
    }

    /// Periodic driver: expires a stuck request and issues the next one if needed.
    pub fn poll(&mut self, local_tip: u64, now: Instant) -> Option<(PeerId, SyncRequest)> {
        if let Some(f) = self.in_flight
            && now.saturating_duration_since(f.sent_at) >= SYNC_REQUEST_TIMEOUT
        {
            self.in_flight = None;
            self.shrink();
        }
        self.next_request(local_tip, now)
    }

    /// Consensus traffic for `height` arrived from `peer` while the local tip is `local_tip`.
    /// Returns `true` if the node should probe that peer's status now (the message proves the
    /// sender is ahead; the probe is rate-limited because the height itself is unauthenticated).
    pub fn should_probe_status(
        &mut self,
        peer: PeerId,
        height: u64,
        local_tip: u64,
        now: Instant,
    ) -> bool {
        if self.incompatible.contains(&peer) || height <= local_tip.saturating_add(1) {
            return false;
        }
        match self.last_status_probe.get(&peer) {
            Some(last)
                if now.saturating_duration_since(*last) < SYNC_STATUS_TRIGGER_MIN_INTERVAL =>
            {
                false
            }
            _ => {
                self.last_status_probe.insert(peer, now);
                true
            }
        }
    }

    fn mark_incompatible(&mut self, peer: PeerId) {
        self.peer_tips.remove(&peer);
        self.incompatible.insert(peer);
        if self.in_flight.is_some_and(|f| f.peer == peer) {
            self.in_flight = None;
        }
    }

    fn shrink(&mut self) {
        self.window = (self.window / 2).max(1);
    }

    fn grow(&mut self) {
        self.window = self
            .window
            .saturating_mul(2)
            .min(MAX_SYNC_BLOCKS_PER_REQUEST as u32);
    }

    fn next_request(&mut self, local_tip: u64, now: Instant) -> Option<(PeerId, SyncRequest)> {
        if self.in_flight.is_some() {
            return None;
        }
        let (peer, tip) = self
            .peer_tips
            .iter()
            .filter(|(p, _)| !self.incompatible.contains(*p))
            .max_by_key(|(p, tip)| (**tip, p.to_bytes()))
            .map(|(p, t)| (*p, *t))?;
        if tip <= local_tip {
            return None;
        }
        let from_height = local_tip + 1;
        let max_blocks = u64::from(self.window).min(tip - local_tip) as u32;
        self.in_flight = Some(InFlight {
            peer,
            from_height,
            sent_at: now,
        });
        Some((
            peer,
            SyncRequest::GetBlocks {
                from_height,
                max_blocks,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: u64 = 7;
    const GENESIS: Hash384 = Hash384([0x11; 48]);

    fn get_blocks(req: Option<(PeerId, SyncRequest)>) -> (PeerId, u64, u32) {
        match req {
            Some((
                p,
                SyncRequest::GetBlocks {
                    from_height,
                    max_blocks,
                },
            )) => (p, from_height, max_blocks),
            other => panic!("expected GetBlocks, got {other:?}"),
        }
    }

    #[test]
    fn keeps_requesting_until_the_peer_tip_is_reached() {
        // Before the fix exactly one batch of 16 was requested per connection: a node 40 blocks
        // behind stopped at height 16 forever.
        let now = Instant::now();
        let peer = PeerId::random();
        let mut sync = BlockSync::new(CHAIN, GENESIS);
        let mut local = 0u64;
        let mut requests = Vec::new();
        let mut next = sync
            .on_status(peer, CHAIN, GENESIS, 40, local, now)
            .unwrap();
        while let Some(req) = next {
            let (p, from, max) = get_blocks(Some(req));
            assert_eq!((p, from), (peer, local + 1));
            requests.push((from, max));
            local += u64::from(max);
            next = sync.on_blocks(peer, max as usize, false, local, now);
        }
        assert_eq!(local, 40);
        assert_eq!(requests, vec![(1, 16), (17, 16), (33, 8)]);
        assert!(!sync.is_requesting());
    }

    #[test]
    fn failures_shrink_the_batch_and_successes_grow_it_back() {
        let now = Instant::now();
        let peer = PeerId::random();
        let mut sync = BlockSync::new(CHAIN, GENESIS);
        let (_, _, max) = get_blocks(sync.on_status(peer, CHAIN, GENESIS, 1_000, 0, now).unwrap());
        assert_eq!(max, 16);
        // e.g. the response exceeded the frame limit and the transport reported a failure.
        let failed = SyncRequest::GetBlocks {
            from_height: 1,
            max_blocks: 16,
        };
        let (_, from, max) = get_blocks(sync.on_request_failed(peer, &failed, 0, now));
        assert_eq!((from, max), (1, 8));
        let failed = SyncRequest::GetBlocks {
            from_height: 1,
            max_blocks: 8,
        };
        let (_, _, max) = get_blocks(sync.on_request_failed(peer, &failed, 0, now));
        assert_eq!(max, 4);
        // A timeout shrinks too.
        let later = now + SYNC_REQUEST_TIMEOUT;
        let (_, _, max) = get_blocks(sync.poll(0, later));
        assert_eq!(max, 2);
        let failed = SyncRequest::GetBlocks {
            from_height: 1,
            max_blocks: 2,
        };
        let (_, _, max) = get_blocks(sync.on_request_failed(peer, &failed, 0, later));
        assert_eq!(max, 1);
        let failed = SyncRequest::GetBlocks {
            from_height: 1,
            max_blocks: 1,
        };
        let (_, _, max) = get_blocks(sync.on_request_failed(peer, &failed, 0, later));
        assert_eq!(max, 1, "never below one block");
        let (_, from, max) = get_blocks(sync.on_blocks(peer, 1, false, 1, later));
        assert_eq!((from, max), (2, 2));
    }

    #[test]
    fn status_from_another_chain_or_genesis_is_rejected() {
        let now = Instant::now();
        let mut sync = BlockSync::new(CHAIN, GENESIS);
        let wrong_chain = PeerId::random();
        let wrong_genesis = PeerId::random();
        assert_eq!(
            sync.on_status(wrong_chain, CHAIN + 1, GENESIS, 99, 0, now),
            Err(StatusRejection::ChainIdMismatch {
                expected: CHAIN,
                actual: CHAIN + 1
            })
        );
        assert!(matches!(
            sync.on_status(wrong_genesis, CHAIN, Hash384([0x22; 48]), 99, 0, now),
            Err(StatusRejection::GenesisMismatch { .. })
        ));
        assert!(sync.is_incompatible(&wrong_chain));
        assert_eq!(sync.best_peer_tip(), None);
        assert!(sync.poll(0, now).is_none());
        assert!(!sync.should_probe_status(wrong_chain, 50, 0, now));
    }

    #[test]
    fn empty_batch_distrusts_the_peer_tip_and_switches_peer() {
        let now = Instant::now();
        let liar = PeerId::random();
        let honest = PeerId::random();
        let mut sync = BlockSync::new(CHAIN, GENESIS);
        sync.on_status(honest, CHAIN, GENESIS, 5, 0, now).unwrap();
        // Only one request is outstanding at a time.
        sync.in_flight = None;
        let (p, _, _) = get_blocks(sync.on_status(liar, CHAIN, GENESIS, 1_000, 0, now).unwrap());
        assert_eq!(p, liar);
        let (p, from, _) = get_blocks(sync.on_blocks(liar, 0, false, 0, now));
        assert_eq!((p, from), (honest, 1));
    }

    #[test]
    fn higher_height_consensus_traffic_triggers_rate_limited_status_probes() {
        let now = Instant::now();
        let peer = PeerId::random();
        let mut sync = BlockSync::new(CHAIN, GENESIS);
        assert!(
            !sync.should_probe_status(peer, 6, 5, now),
            "next height is normal traffic"
        );
        assert!(sync.should_probe_status(peer, 9, 5, now));
        assert!(!sync.should_probe_status(peer, 9, 5, now + Duration::from_millis(500)));
        assert!(sync.should_probe_status(peer, 9, 5, now + SYNC_STATUS_TRIGGER_MIN_INTERVAL));
    }
}
