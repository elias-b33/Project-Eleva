//! Audit finding #8: gossiped transactions are validated off the consensus task with cheap
//! checks first, and each gets a gossipsub verdict (Accept / Ignore / Reject).

use eleva_core::{
    BASE_UNITS_PER_ELV, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig, MAX_SUPPLY_ATOMIC,
    Transaction, UnsignedTransaction,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_mempool::{Mempool, MempoolConfig};
use eleva_network::MessageAcceptance;
use eleva_node::gossip::ingest_gossip_transaction;
use eleva_storage::{LedgerStore, RedbLedgerStore};
use std::sync::{Arc, RwLock};

fn transfer(kp: &KeyPair, to: Address, nonce: u64, chain: u64) -> Transaction {
    UnsignedTransaction::new_transfer(
        chain,
        Address::from_public_key(kp.public_key()),
        to,
        BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        nonce,
        vec![],
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(kp)
    .unwrap()
}

#[tokio::test]
async fn gossiped_transactions_get_verdicts_and_valid_ones_reach_the_mempool() {
    let chain = Network::Testnet.chain_id();
    let alice = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x61; 32]).unwrap();
    let bob = Address::from_public_key(
        KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x62; 32])
            .unwrap()
            .public_key(),
    );
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(RedbLedgerStore::open_or_create(tmp.path().join("l.redb")).unwrap());
    let genesis = GenesisConfig {
        chain_id: chain,
        timestamp_ms: 1_700_000_000_000,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: Address::from_public_key(alice.public_key()),
            amount: MAX_SUPPLY_ATOMIC,
            label: "alice".into(),
        }],
    };
    let (block, state) = genesis.build_genesis().unwrap();
    store
        .commit_genesis(&block, &state, DEFAULT_MIN_TX_FEE)
        .unwrap();
    let mempool = Arc::new(RwLock::new(Mempool::new(MempoolConfig::new(chain))));

    // Valid: verified on the blocking pool, admitted, forwarded.
    let ok = transfer(&alice, bob, 0, chain);
    assert_eq!(
        ingest_gossip_transaction(&store, &mempool, ok.clone()).await,
        MessageAcceptance::Accept
    );
    assert!(mempool.read().unwrap().contains(&ok.tx_id().unwrap()));

    // Duplicate: not forwarded again, not penalised.
    assert_eq!(
        ingest_gossip_transaction(&store, &mempool, ok).await,
        MessageAcceptance::Ignore
    );

    // Forged signature with a state-invalid nonce: dropped by the cheap checks (Ignore), the
    // signature is never verified.
    let mut stale_forged = transfer(&alice, bob, 7, chain);
    stale_forged.signature[3] ^= 1;
    assert_eq!(
        ingest_gossip_transaction(&store, &mempool, stale_forged).await,
        MessageAcceptance::Ignore
    );

    // Forged signature that passes the cheap checks: provably invalid -> Reject.
    let mut forged = transfer(&alice, bob, 1, chain);
    forged.signature[3] ^= 1;
    assert_eq!(
        ingest_gossip_transaction(&store, &mempool, forged).await,
        MessageAcceptance::Reject
    );

    // Wrong chain: Reject.
    let foreign = transfer(&alice, bob, 1, Network::Devnet.chain_id());
    assert_eq!(
        ingest_gossip_transaction(&store, &mempool, foreign).await,
        MessageAcceptance::Reject
    );
    assert_eq!(mempool.read().unwrap().len(), 1);
}
