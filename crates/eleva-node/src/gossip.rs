//! Gossip ingestion helpers for the BFT validator node (audit finding #8).
//!
//! Transaction gossip is processed on its own task: cheap stateless and stateful checks run
//! first (no signature verification), the post-quantum signature is verified on Tokio's blocking
//! pool, and only the final, cheap admission step takes the mempool write lock. The consensus
//! task never verifies gossiped transactions.
//!
//! Every gossip message gets a validation verdict for gossipsub: `Accept` (forward), `Ignore`
//! (do not forward, no penalty: duplicates, stale or state-dependent failures) or `Reject` (do
//! not forward and penalise the sender's peer score: provably invalid content).

use eleva_consensus::ConsensusError;
use eleva_core::{CoreError, Transaction};
use eleva_mempool::{Mempool, MempoolError, VerifiedTransaction};
use eleva_network::MessageAcceptance;
use eleva_storage::LedgerStore;
use std::sync::{Arc, RwLock};

/// Whether a core validation error proves the message itself is invalid (independent of the
/// local node's state), i.e. whether relaying peers should be penalised for it.
fn core_error_is_invalid_content(err: &CoreError) -> bool {
    matches!(
        err,
        CoreError::Crypto(_)
            | CoreError::Encoding(_)
            | CoreError::UnexpectedEof(_)
            | CoreError::TrailingBytes(_)
            | CoreError::SizeLimitExceeded { .. }
            | CoreError::UnsupportedVersion { .. }
            | CoreError::UnsupportedTxType(_)
            | CoreError::ChainIdMismatch { .. }
            | CoreError::ZeroAmount
            | CoreError::SenderAddressMismatch
            | CoreError::ProposerAddressMismatch
            | CoreError::TxCountMismatch { .. }
            | CoreError::TxMerkleRootMismatch { .. }
    )
}

/// Gossipsub verdict for a mempool admission error.
pub fn tx_error_acceptance(err: &MempoolError) -> MessageAcceptance {
    match err {
        MempoolError::Crypto(_) => MessageAcceptance::Reject,
        MempoolError::Core(core) if core_error_is_invalid_content(core) => {
            MessageAcceptance::Reject
        }
        // Duplicates, nonce/balance/queue/pool-capacity failures depend on local state.
        _ => MessageAcceptance::Ignore,
    }
}

/// Gossipsub verdict for a consensus message of height `msg_height`, received while the engine
/// was at `local_height`, given the engine's result.
///
/// Only messages for the current height that the engine processed successfully are forwarded;
/// stale or future-height messages are not (the engine does not verify them). Provably invalid
/// messages (bad signatures, wrong chain, unexpected proposer, unknown validator, malformed or
/// sub-quorum certificates) are rejected.
pub fn consensus_gossip_acceptance(
    msg_height: u64,
    local_height: u64,
    result: Result<(), &ConsensusError>,
) -> MessageAcceptance {
    match result {
        Err(
            ConsensusError::Crypto(_)
            | ConsensusError::UnexpectedProposer { .. }
            | ConsensusError::UnknownValidator(_)
            | ConsensusError::InvalidBftMessage(_)
            | ConsensusError::InsufficientQuorum { .. }
            | ConsensusError::InvalidEquivocationEvidence(_),
        ) => MessageAcceptance::Reject,
        Err(ConsensusError::Core(core)) if core_error_is_invalid_content(core) => {
            MessageAcceptance::Reject
        }
        Err(_) => MessageAcceptance::Ignore,
        Ok(()) if msg_height == local_height => MessageAcceptance::Accept,
        Ok(()) => MessageAcceptance::Ignore,
    }
}

/// Validates and admits a gossiped transaction without blocking an async executor thread on
/// signature verification. Returns the gossipsub verdict.
///
/// 1. Sender account lookup + [`Mempool::precheck`] under a read lock (duplicate, cheap
///    stateless checks, nonce, per-sender queue, balance): no signature verification.
/// 2. [`VerifiedTransaction::verify`] on the blocking thread pool.
/// 3. [`Mempool::submit_verified`] under the write lock (cheap re-check + insert).
pub async fn ingest_gossip_transaction<S>(
    store: &S,
    mempool: &Arc<RwLock<Mempool>>,
    tx: Transaction,
) -> MessageAcceptance
where
    S: LedgerStore,
{
    let Ok(sender_account) = store.get_account(&tx.unsigned.sender) else {
        return MessageAcceptance::Ignore;
    };
    let (chain_id, min_tx_fee) = {
        let Ok(pool) = mempool.read() else {
            return MessageAcceptance::Ignore;
        };
        if let Err(err) = pool.precheck(&tx, &sender_account) {
            return tx_error_acceptance(&err);
        }
        (pool.config().chain_id, pool.config().min_tx_fee)
    };

    let verified = match tokio::task::spawn_blocking(move || {
        VerifiedTransaction::verify(tx, chain_id, min_tx_fee)
    })
    .await
    {
        Ok(Ok(verified)) => verified,
        Ok(Err(err)) => return tx_error_acceptance(&err),
        Err(_) => return MessageAcceptance::Ignore,
    };

    let Ok(mut pool) = mempool.write() else {
        return MessageAcceptance::Ignore;
    };
    match pool.submit_verified(verified, sender_account) {
        Ok(_) => MessageAcceptance::Accept,
        Err(err) => tx_error_acceptance(&err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eleva_crypto::{Address, CryptoError, KeyPair, SignatureAlgorithm};

    #[test]
    fn consensus_verdicts() {
        let bad_sig = ConsensusError::Crypto(CryptoError::VerificationFailed);
        assert_eq!(
            consensus_gossip_acceptance(5, 5, Err(&bad_sig)),
            MessageAcceptance::Reject
        );
        let wrong_chain = ConsensusError::Core(CoreError::ChainIdMismatch {
            expected: 1,
            actual: 2,
        });
        assert_eq!(
            consensus_gossip_acceptance(5, 5, Err(&wrong_chain)),
            MessageAcceptance::Reject
        );
        // A finalized block that does not extend our tip may just mean we are behind.
        let behind = ConsensusError::Core(CoreError::InvalidBlockHeight {
            expected: 5,
            actual: 9,
        });
        assert_eq!(
            consensus_gossip_acceptance(9, 5, Err(&behind)),
            MessageAcceptance::Ignore
        );
        assert_eq!(
            consensus_gossip_acceptance(5, 5, Ok(())),
            MessageAcceptance::Accept
        );
        // Stale and future-height messages are not verified by the engine: never forwarded.
        assert_eq!(
            consensus_gossip_acceptance(4, 5, Ok(())),
            MessageAcceptance::Ignore
        );
        assert_eq!(
            consensus_gossip_acceptance(6, 5, Ok(())),
            MessageAcceptance::Ignore
        );
    }

    #[test]
    fn transaction_verdicts() {
        assert_eq!(
            tx_error_acceptance(&MempoolError::Core(CoreError::Crypto(
                CryptoError::VerificationFailed
            ))),
            MessageAcceptance::Reject
        );
        assert_eq!(
            tx_error_acceptance(&MempoolError::NonceTooLow {
                address: Address::from_public_key(
                    KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[1u8; 32])
                        .unwrap()
                        .public_key()
                ),
                committed: 3,
                actual: 1
            }),
            MessageAcceptance::Ignore
        );
    }
}
