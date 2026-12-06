//! Regression test for audit finding #6: accounts controlled by SLH-DSA keys could receive ELV but
//! never spend it, because every SLH-DSA-signed transaction (~29.3 KiB, of which 29,792 bytes is
//! the FIPS 205 signature) exceeded the global 16,384-byte `MAX_TX_BYTES` limit and was rejected
//! by the decoder and by `verify_stateless`.
//!
//! The PoC `poc_slh_dsa_account_cannot_spend` is kept under its original name; it now asserts that
//! the spend succeeds end to end: raw hex through the RPC service (within the RPC body limit) ->
//! mempool -> block selection -> sealed block -> persisted state -> cold restart integrity audit.

use eleva_core::{
    BASE_UNITS_PER_ELV, Block, CanonicalCodec, DEFAULT_MIN_TX_FEE, GenesisAllocation,
    GenesisConfig, MAX_MEMO_BYTES, MAX_SLH_DSA_TX_BYTES, MAX_SUPPLY_ATOMIC, MAX_TX_BYTES,
    Transaction, UnsignedTransaction,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_node::{ElevaNode, NodeConfig, current_unix_ms};
use eleva_rpc::{MAX_RPC_BODY_BYTES, RpcConfig, RpcService, SubmitTxRequest};

fn spend_from_slh_dsa_account(alg: SignatureAlgorithm, seed: u8) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let data_dir = tmp.path().join("node");

    let validator_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x11; 32]).unwrap();
    let treasury_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x22; 32]).unwrap();
    let slh_kp = KeyPair::from_seed(alg, &[seed; 32]).unwrap();
    let recipient_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x33; 32]).unwrap();
    let slh_addr = Address::from_public_key(slh_kp.public_key());
    let recipient_addr = Address::from_public_key(recipient_kp.public_key());

    let slh_funding = 1_000 * BASE_UNITS_PER_ELV;
    let genesis = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: current_unix_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: Address::from_public_key(treasury_kp.public_key()),
                amount: MAX_SUPPLY_ATOMIC - slh_funding,
                label: "treasury".into(),
            },
            GenesisAllocation {
                address: slh_addr,
                amount: slh_funding,
                label: "slh-dsa account".into(),
            },
        ],
    };

    // Largest possible transfer: full 128-byte memo.
    let amount = 250 * BASE_UNITS_PER_ELV;
    let tx = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        slh_addr,
        recipient_addr,
        amount,
        DEFAULT_MIN_TX_FEE,
        0,
        vec![0xAB; MAX_MEMO_BYTES],
        alg,
    )
    .unwrap()
    .sign(&slh_kp)
    .unwrap();
    let raw = tx.encode_canonical().unwrap();
    assert!(
        raw.len() > MAX_TX_BYTES && raw.len() <= MAX_SLH_DSA_TX_BYTES,
        "SLH-DSA tx is {} bytes",
        raw.len()
    );

    // Decoder and stateless validation accept it (both used to fail with SizeLimitExceeded).
    let decoded = Transaction::decode_canonical(&raw).expect("SLH-DSA tx must decode");
    assert_eq!(decoded, tx);
    decoded
        .verify_stateless(Network::Devnet.chain_id(), DEFAULT_MIN_TX_FEE)
        .expect("SLH-DSA tx must pass stateless validation");

    // The hex submission still fits the RPC body limit.
    let raw_hex = hex::encode(&raw);
    let body = serde_json::to_vec(&SubmitTxRequest {
        raw_tx_hex: raw_hex.clone(),
    })
    .unwrap();
    assert!(
        body.len() < MAX_RPC_BODY_BYTES,
        "submit body {} B must fit the {} B RPC limit",
        body.len(),
        MAX_RPC_BODY_BYTES
    );

    let tip_hash_after_spend = {
        let node = ElevaNode::start(
            NodeConfig {
                data_dir: data_dir.clone(),
                network: Network::Devnet,
                genesis,
            },
            validator_kp.clone(),
        )
        .expect("start node");
        let (network, engine) = node.into_engine();
        let rpc = RpcService::new(engine, RpcConfig::new(network), None).expect("rpc");

        let sub = rpc.submit_raw_tx_hex(&raw_hex).expect("submit SLH-DSA tx");
        assert_eq!(sub.status, "pending");
        assert_eq!(sub.encoded_bytes, raw.len());

        let sealed = rpc
            .seal_pending_block()
            .expect("seal")
            .expect("block with the SLH-DSA tx");
        assert_eq!(sealed.height, 1);
        assert_eq!(sealed.tx_count, 1);

        let sender = rpc
            .account_by_address(&slh_addr.to_bech32m(network).unwrap())
            .unwrap();
        assert_eq!(sender.nonce, 1);
        assert_eq!(
            sender.balance_atomic,
            slh_funding - amount - DEFAULT_MIN_TX_FEE
        );
        let recipient = rpc
            .account_by_address(&recipient_addr.to_bech32m(network).unwrap())
            .unwrap();
        assert_eq!(recipient.balance_atomic, amount);
        rpc.status().unwrap().tip_hash
    };

    // Cold restart re-validates the stored chain, including the block carrying the SLH-DSA tx.
    let node = ElevaNode::restart(&data_dir, validator_kp).expect("restart");
    node.verify_integrity().expect("integrity audit");
    let (network, engine) = node.into_engine();
    let rpc = RpcService::new(engine, RpcConfig::new(network), None).expect("rpc");
    assert_eq!(rpc.status().unwrap().tip_hash, tip_hash_after_spend);
    let detail = rpc.block_by_height(1).unwrap();
    assert_eq!(detail.transactions.len(), 1);

    // A block carrying the SLH-DSA transaction round-trips through the canonical block codec.
    let any_header = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: 1,
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: slh_addr,
            amount: 1,
            label: String::new(),
        }],
    }
    .build_genesis()
    .unwrap()
    .0
    .header;
    let block = Block {
        header: any_header,
        transactions: vec![tx],
    };
    let encoded_block = block.encode_canonical().unwrap();
    assert_eq!(Block::decode_canonical(&encoded_block).unwrap(), block);
}

#[test]
fn poc_slh_dsa_account_cannot_spend() {
    spend_from_slh_dsa_account(SignatureAlgorithm::SlhDsaSha2_256s, 0x51);
}

#[test]
fn slh_dsa_shake_account_can_spend() {
    spend_from_slh_dsa_account(SignatureAlgorithm::SlhDsaShake256s, 0x52);
}
