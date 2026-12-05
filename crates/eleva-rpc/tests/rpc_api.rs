use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use eleva_consensus::SingleNodeEngine;
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    MAX_SUPPLY_ATOMIC, UnsignedTransaction, format_elv,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_rpc::{
    AccountDto, BlockDetailDto, BlockSummaryDto, ChainEvent, ErrorEnvelope, FaucetConfig,
    FaucetRequest, FaucetResponse, HealthDto, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR, JsonRpcResponse, MAX_RPC_BODY_BYTES, MempoolDto, NetworkStatusDto,
    RpcConfig, RpcError, RpcService, SubmitTxRequest, SubmitTxResponse, TransactionDto,
    build_router,
};
use eleva_storage::RedbLedgerStore;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

struct TestFixture {
    _tmp: TempDir,
    service: RpcService,
    faucet_kp: KeyPair,
    validator_kp: KeyPair,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn setup_fixture(auto_seal: bool, cooldown_secs: u64, max_writes: u32) -> TestFixture {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("ledger.redb");
    let store = RedbLedgerStore::open_or_create(&db_path).expect("open redb");

    let validator_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("validator kp");
    let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("faucet kp");
    let faucet_addr = Address::from_public_key(faucet_kp.public_key());

    let genesis = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: now_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: faucet_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Devnet Faucet Treasury".into(),
        }],
    };

    let engine = SingleNodeEngine::initialize_or_load(store, &genesis, validator_kp.clone())
        .expect("engine");

    let rpc_cfg = RpcConfig {
        auto_seal_on_submit: auto_seal,
        max_write_requests_per_min: max_writes,
        max_faucet_requests_per_min: max_writes,
        ..RpcConfig::new(Network::Devnet)
    };
    let faucet_cfg = FaucetConfig {
        keypair: faucet_kp.clone(),
        drip_amount: 100 * BASE_UNITS_PER_ELV,
        cooldown_secs,
    };
    let service = RpcService::new(engine, rpc_cfg, Some(faucet_cfg)).expect("rpc service");

    TestFixture {
        _tmp: tmp,
        service,
        faucet_kp,
        validator_kp,
    }
}

async fn send_json<T: DeserializeOwned>(
    app: &axum::Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, T) {
    let mut builder = Request::builder().method(method).uri(uri);
    let req_body = match body {
        Some(v) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let req = builder.body(req_body).unwrap();
    let resp = app.clone().oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
    let parsed: T = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "failed to deserialize response (status {status}): {e}; body={}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

#[tokio::test]
async fn health_and_status_report_exact_genesis_with_zero_fabricated_metrics() {
    let fx = setup_fixture(false, 60, 120);
    let app = build_router(fx.service.clone());

    let (st, health): (StatusCode, HealthDto) = send_json(&app, Method::GET, "/health", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(health.status, "ok");
    assert_eq!(health.network, Network::Devnet);
    assert_eq!(
        health.chain_id_hex,
        format!("0x{:016x}", Network::Devnet.chain_id())
    );
    assert_eq!(health.tip_height, 0);

    let (st, status): (StatusCode, NetworkStatusDto) =
        send_json(&app, Method::GET, "/api/v1/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status.network, Network::Devnet);
    assert_eq!(status.chain_id, Network::Devnet.chain_id());
    assert_eq!(
        status.signature_algorithm,
        SignatureAlgorithm::MlDsa87.name()
    );
    assert_eq!(status.hash_algorithm, "SHA-384 (NIST FIPS 180-4)");
    assert_eq!(status.tip_height, 0);
    assert_eq!(status.tip_hash, status.genesis_hash);
    assert_eq!(status.circulating_supply_atomic, MAX_SUPPLY_ATOMIC);
    assert_eq!(status.circulating_supply_elv, format_elv(MAX_SUPPLY_ATOMIC));
    assert_eq!(status.max_supply_atomic, MAX_SUPPLY_ATOMIC);
    assert_eq!(status.total_burned_atomic, 0);
    assert_eq!(status.min_tx_fee_atomic, DEFAULT_MIN_TX_FEE);
    assert_eq!(status.mempool_tx_count, 0);
    assert_eq!(status.mempool_bytes, 0);
    assert_eq!(status.active_peers, 0);
    assert_eq!(status.avg_block_time_ms, None);
    assert_eq!(status.recent_tps, 0.0);
    assert!(status.faucet_enabled);

    // Genesis block must be queryable via /api/v1/blocks and /api/v1/blocks/0 and /api/v1/blocks/{hash}
    let (st, blocks): (StatusCode, Vec<BlockSummaryDto>) =
        send_json(&app, Method::GET, "/api/v1/blocks?limit=20", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].height, 0);
    assert_eq!(blocks[0].proposer_bech32m, "genesis");
    assert_eq!(blocks[0].hash, status.genesis_hash);

    let (st, b0_by_height): (StatusCode, BlockDetailDto) =
        send_json(&app, Method::GET, "/api/v1/blocks/0", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b0_by_height.height, 0);
    assert!(b0_by_height.transactions.is_empty());

    let (st, b0_by_hash): (StatusCode, BlockDetailDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/blocks/{}", status.genesis_hash),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b0_by_hash, b0_by_height);
}

#[tokio::test]
async fn faucet_refuses_mainnet_reserved() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let store = RedbLedgerStore::open_or_create(tmp.path().join("ledger.redb")).expect("redb");
    let validator_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let faucet_addr = Address::from_public_key(faucet_kp.public_key());

    let genesis = GenesisConfig {
        chain_id: Network::MainnetReserved.chain_id(),
        timestamp_ms: now_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: faucet_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Reserved".into(),
        }],
    };
    let engine = SingleNodeEngine::initialize_or_load(store, &genesis, validator_kp).unwrap();
    let res = RpcService::new(
        engine,
        RpcConfig::new(Network::MainnetReserved),
        Some(FaucetConfig {
            keypair: faucet_kp,
            drip_amount: 100 * BASE_UNITS_PER_ELV,
            cooldown_secs: 60,
        }),
    );
    assert!(matches!(res, Err(RpcError::FaucetDisabled(_))));
}

#[tokio::test]
async fn faucet_funds_wallet_confirms_balance_and_enforces_cooldown_429() {
    let fx = setup_fixture(false, 60, 120);
    let app = build_router(fx.service.clone());

    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let alice_bech32m = alice_addr.to_bech32m(Network::Devnet).unwrap();

    // First faucet drip succeeds and confirms immediately
    let (st, drip): (StatusCode, FaucetResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(
            serde_json::to_value(FaucetRequest {
                address: alice_bech32m.clone(),
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(drip.recipient, alice_bech32m);
    assert_eq!(drip.amount_atomic, 100 * BASE_UNITS_PER_ELV);
    assert_eq!(drip.block_height, Some(1));

    // Verify balance via GET /api/v1/address/{addr}
    let (st, acct): (StatusCode, AccountDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/address/{alice_bech32m}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(acct.address_bech32m, alice_bech32m);
    assert_eq!(acct.balance_atomic, 100 * BASE_UNITS_PER_ELV);
    assert_eq!(acct.nonce, 0);
    assert_eq!(acct.confirmed_tx_count, 1);
    assert_eq!(acct.confirmed_txs.len(), 1);
    assert_eq!(acct.confirmed_txs[0].tx_id, drip.tx_id);
    assert!(acct.pending_txs.is_empty());

    // Immediate second faucet request within cooldown MUST fail with HTTP 429
    let (st2, err_env): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(json!({ "address": alice_bech32m })),
    )
    .await;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS);
    assert!(err_env.error.message.contains("cooldown"));

    // Cross-network Bech32m address (Testnet telv1... sent to Devnet) MUST fail with HTTP 400
    let wrong_net_addr = alice_addr.to_bech32m(Network::Testnet).unwrap();
    let (st3, _): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(json!({ "address": wrong_net_addr })),
    )
    .await;
    assert_eq!(st3, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn submit_valid_tx_reject_forged_400_and_oversized_413() {
    let fx = setup_fixture(false, 60, 120);
    let app = build_router(fx.service.clone());

    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());
    let alice_bech32m = alice_addr.to_bech32m(Network::Devnet).unwrap();
    let bob_bech32m = bob_addr.to_bech32m(Network::Devnet).unwrap();

    // Fund Alice via faucet (seals block #1)
    let (st, _drip): (StatusCode, FaucetResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(json!({ "address": alice_bech32m })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 1. Submit real ML-DSA-87 signed tx Alice -> Bob (remains pending until sealed)
    let transfer_amt = 25 * BASE_UNITS_PER_ELV;
    let tx = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        alice_addr,
        bob_addr,
        transfer_amt,
        DEFAULT_MIN_TX_FEE,
        0,
        b"hello from M3 RPC".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&alice_kp)
    .unwrap();
    let raw_hex = hex::encode(tx.encode_canonical().unwrap());
    let expected_tx_id = tx.tx_id().unwrap().to_hex();

    let (st, submit_res): (StatusCode, SubmitTxResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/tx/submit",
        Some(
            serde_json::to_value(SubmitTxRequest {
                raw_tx_hex: raw_hex,
            })
            .unwrap(),
        ),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(submit_res.tx_id, expected_tx_id);
    assert_eq!(submit_res.status, "pending");
    assert_eq!(submit_res.block_height, None);

    // Verify visible in GET /api/v1/mempool and GET /api/v1/txs/{txid}
    let (st, mp): (StatusCode, MempoolDto) =
        send_json(&app, Method::GET, "/api/v1/mempool", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(mp.stats.tx_count, 1);
    assert_eq!(mp.pending.len(), 1);
    assert_eq!(mp.pending[0].tx_id, expected_tx_id);
    assert_eq!(mp.pending[0].status, "pending");

    let (st, pending_tx): (StatusCode, TransactionDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/txs/{expected_tx_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pending_tx.status, "pending");
    assert_eq!(pending_tx.memo_utf8_lossy, "hello from M3 RPC");

    // Seal pending block via POST /api/v1/dev/seal -> block #2
    let (st, sealed): (StatusCode, Option<BlockSummaryDto>) =
        send_json(&app, Method::POST, "/api/v1/dev/seal", None).await;
    assert_eq!(st, StatusCode::OK);
    let b2 = sealed.expect("block #2 must seal");
    assert_eq!(b2.height, 2);
    assert_eq!(b2.tx_count, 1);
    assert_eq!(
        b2.proposer_bech32m,
        Address::from_public_key(fx.validator_kp.public_key())
            .to_bech32m(Network::Devnet)
            .unwrap()
    );

    // Now GET /api/v1/txs/{txid} reports confirmed at height 2, and mempool is empty
    let (st, confirmed_tx): (StatusCode, TransactionDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/txs/{expected_tx_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(confirmed_tx.status, "confirmed");
    assert_eq!(confirmed_tx.block_height, Some(2));
    assert_eq!(confirmed_tx.block_hash.as_deref(), Some(b2.hash.as_str()));

    let (st, recent): (StatusCode, Vec<TransactionDto>) =
        send_json(&app, Method::GET, "/api/v1/txs/recent?limit=10", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(recent.len(), 2);
    assert_eq!(recent[0].tx_id, expected_tx_id);

    let (st, bob_acct): (StatusCode, AccountDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/address/{bob_bech32m}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(bob_acct.balance_atomic, transfer_amt);

    // Status now has height == 2, so avg_block_time_ms is Some (computed strictly from real headers)
    let (st, status): (StatusCode, NetworkStatusDto) =
        send_json(&app, Method::GET, "/api/v1/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status.tip_height, 2);
    assert!(status.avg_block_time_ms.is_some());
    assert!(status.recent_tps.is_finite());

    // 2. Reject forged ML-DSA-87 signature with HTTP 400
    let mut forged = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        alice_addr,
        bob_addr,
        5 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        1,
        b"forged".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&alice_kp)
    .unwrap();
    forged.signature[42] ^= 0xFF;
    let forged_hex = hex::encode(forged.encode_canonical().unwrap());

    let (st, err_env): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::POST,
        "/api/v1/tx/submit",
        Some(json!({ "raw_tx_hex": forged_hex })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(!err_env.error.message.is_empty());

    // 3. Reject oversized payload (> 64 KiB) with HTTP 413 Payload Too Large
    let huge_hex = "ab".repeat(MAX_RPC_BODY_BYTES + 1024);
    let oversized_body = serde_json::to_vec(&json!({ "raw_tx_hex": huge_hex })).unwrap();
    assert!(oversized_body.len() > MAX_RPC_BODY_BYTES);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/tx/submit")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(oversized_body))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Also verify block lookups by height & hash for block #2
    let (st, b2_detail_h): (StatusCode, BlockDetailDto) =
        send_json(&app, Method::GET, "/api/v1/blocks/2", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b2_detail_h.transactions.len(), 1);
    assert_eq!(b2_detail_h.transactions[0].tx_id, expected_tx_id);

    let (st, b2_detail_hash): (StatusCode, BlockDetailDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/blocks/{}", b2.hash),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(b2_detail_hash, b2_detail_h);
}

#[tokio::test]
async fn jsonrpc_2_0_dispatch_covers_all_methods_and_error_codes() {
    let fx = setup_fixture(true, 60, 120);
    let app = build_router(fx.service.clone());

    // 1. eleva_getStatus
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "eleva_getStatus" })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(resp.error.is_none());
    let status: NetworkStatusDto = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(status.tip_height, 0);

    // 2. eleva_requestFaucet -> funds Alice
    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let bob_addr = Address::from_public_key(bob_kp.public_key());
    let alice_bech32m = alice_addr.to_bech32m(Network::Devnet).unwrap();
    let bob_bech32m = bob_addr.to_bech32m(Network::Devnet).unwrap();

    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "eleva_requestFaucet",
            "params": [alice_bech32m]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(resp.error.is_none());
    let drip: FaucetResponse = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(drip.block_height, Some(1));

    // 3. eleva_sendRawTransaction (auto_seal=true -> confirms in block #2)
    let tx = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        alice_addr,
        bob_addr,
        15 * BASE_UNITS_PER_ELV,
        DEFAULT_MIN_TX_FEE,
        0,
        b"jsonrpc tx".to_vec(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&alice_kp)
    .unwrap();
    let raw_hex = hex::encode(tx.encode_canonical().unwrap());

    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": "tx-submit",
            "method": "eleva_sendRawTransaction",
            "params": { "raw_tx_hex": raw_hex }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(resp.error.is_none());
    let sub: SubmitTxResponse = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(sub.status, "confirmed");
    assert_eq!(sub.block_height, Some(2));

    // 4. eleva_getAccount
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "eleva_getAccount",
            "params": [bob_bech32m]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bob_acct: AccountDto = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(bob_acct.balance_atomic, 15 * BASE_UNITS_PER_ELV);

    // 5. eleva_getTransaction
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "eleva_getTransaction",
            "params": [sub.tx_id]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let tx_dto: TransactionDto = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(tx_dto.block_height, Some(2));
    assert_eq!(tx_dto.status, "confirmed");

    // 6. eleva_getBlockByHeight & eleva_getBlockByHash
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "eleva_getBlockByHeight",
            "params": [2]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let b2: BlockDetailDto = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(b2.height, 2);
    assert_eq!(b2.transactions.len(), 1);

    let (st, b2_hash_resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "eleva_getBlockByHash",
            "params": { "hash": b2.hash }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let b2_hash: BlockDetailDto = serde_json::from_value(b2_hash_resp.result.unwrap()).unwrap();
    assert_eq!(b2_hash, b2);

    // 6b. eleva_getMempool & eleva_sealBlock (empty mempool -> null)
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "eleva_getMempool",
            "params": [10]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let mp: MempoolDto = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(mp.stats.tx_count, 0);

    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 72,
            "method": "eleva_sealBlock"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resp.result, Some(Value::Null));

    // 7. Unknown method -> -32601
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "eleva_doesNotExist",
            "params": []
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(resp.result.is_none());
    assert_eq!(resp.error.unwrap().code, JSONRPC_METHOD_NOT_FOUND);

    // 8. Invalid JSON-RPC version -> -32600
    let (st, resp): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "1.0",
            "id": 9,
            "method": "eleva_getStatus"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(resp.error.unwrap().code, JSONRPC_INVALID_REQUEST);

    // 9. Malformed JSON -> -32700 Parse Error
    let req = Request::builder()
        .method(Method::POST)
        .uri("/rpc")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not-valid-json"))
        .unwrap();
    let raw_resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(raw_resp.status(), StatusCode::OK);
    let bytes = to_bytes(raw_resp.into_body(), 1024 * 64).await.unwrap();
    let parse_resp: JsonRpcResponse = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parse_resp.error.unwrap().code, JSONRPC_PARSE_ERROR);
}

#[tokio::test]
async fn real_bound_tcp_server_serves_http_and_websocket_chain_events() {
    let fx = setup_fixture(false, 60, 120);
    let service = fx.service.clone();
    let _faucet_pk = fx.faucet_kp.public_key();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 127.0.0.1:0");
    let addr = listener.local_addr().expect("local addr");

    let server_handle = tokio::spawn({
        let svc = service.clone();
        async move {
            axum::serve(listener, build_router(svc)).await.unwrap();
        }
    });

    // 1. Live HTTP/1.1 GET /health over actual TCP socket
    let health_json = tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(addr).expect("connect tcp");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    })
    .await
    .unwrap();
    assert!(health_json.starts_with("HTTP/1.1 200 OK"));
    let body_part = health_json.split("\r\n\r\n").nth(1).unwrap();
    let health: HealthDto = serde_json::from_str(body_part).unwrap();
    assert_eq!(health.status, "ok");
    assert_eq!(health.tip_height, 0);

    // 2. Live RFC 6455 WebSocket upgrade on /ws receiving PendingTx + NewBlock events
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let ws_task = tokio::task::spawn_blocking(move || {
        let mut stream = TcpStream::connect(addr).expect("ws connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let handshake = format!(
            "GET /ws HTTP/1.1\r\n\
             Host: {addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(handshake.as_bytes()).unwrap();

        // Read until end of HTTP 101 headers
        let mut hdr_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).expect("read ws handshake");
            hdr_buf.push(byte[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr_buf);
        assert!(
            hdr_str.starts_with("HTTP/1.1 101"),
            "expected 101 Switching Protocols, got: {hdr_str}"
        );

        let _ = ready_tx.send(());

        // Read 2 text frames: PendingTx and NewBlock
        let frame1 = read_ws_text_frame(&mut stream);
        let frame2 = read_ws_text_frame(&mut stream);
        (frame1, frame2)
    });

    // Wait until WS client is subscribed, then trigger a real faucet drip (PendingTx + NewBlock)
    ready_rx.await.unwrap();
    // Brief yield so Axum's WS task completes `service.subscribe_events()` before broadcast
    tokio::time::sleep(Duration::from_millis(50)).await;

    let wallet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let wallet_bech32m = Address::from_public_key(wallet_kp.public_key())
        .to_bech32m(Network::Devnet)
        .unwrap();
    let drip = service
        .request_faucet(&wallet_bech32m)
        .expect("faucet drip");
    assert_eq!(drip.block_height, Some(1));

    let (raw_ev1, raw_ev2) = ws_task.await.unwrap();
    let ev1: ChainEvent = serde_json::from_str(&raw_ev1).expect("parse event 1");
    let ev2: ChainEvent = serde_json::from_str(&raw_ev2).expect("parse event 2");

    match ev1 {
        ChainEvent::PendingTx {
            tx_id, recipient, ..
        } => {
            assert_eq!(tx_id, drip.tx_id);
            assert_eq!(recipient, wallet_bech32m);
        }
        other => panic!("expected PendingTx first, got {other:?}"),
    }
    match ev2 {
        ChainEvent::NewBlock {
            height, tx_count, ..
        } => {
            assert_eq!(height, 1);
            assert_eq!(tx_count, 1);
        }
        other => panic!("expected NewBlock second, got {other:?}"),
    }

    server_handle.abort();
}

fn read_ws_text_frame(stream: &mut TcpStream) -> String {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).expect("read ws frame hdr");
    assert_eq!(header[0] & 0x0F, 0x01, "expected WebSocket text frame");
    let masked = (header[1] & 0x80) != 0;
    assert!(!masked, "server->client WS frames must not be masked");

    let len_byte = header[1] & 0x7F;
    let payload_len: usize = match len_byte {
        0..=125 => len_byte as usize,
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext).expect("read 16-bit ws len");
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext).expect("read 64-bit ws len");
            u64::from_be_bytes(ext) as usize
        }
        _ => unreachable!(),
    };

    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload).expect("read ws payload");
    String::from_utf8(payload).expect("utf8 ws frame")
}

#[tokio::test]
async fn write_rate_limiter_enforces_429_cap() {
    let fx = setup_fixture(false, 0, 2);
    let app = build_router(fx.service.clone());

    let w1 = Address::from_public_key(
        KeyPair::generate(SignatureAlgorithm::MlDsa87)
            .unwrap()
            .public_key(),
    )
    .to_bech32m(Network::Devnet)
    .unwrap();
    let w2 = Address::from_public_key(
        KeyPair::generate(SignatureAlgorithm::MlDsa87)
            .unwrap()
            .public_key(),
    )
    .to_bech32m(Network::Devnet)
    .unwrap();
    let w3 = Address::from_public_key(
        KeyPair::generate(SignatureAlgorithm::MlDsa87)
            .unwrap()
            .public_key(),
    )
    .to_bech32m(Network::Devnet)
    .unwrap();

    let (s1, _): (StatusCode, FaucetResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(json!({ "address": w1 })),
    )
    .await;
    let (s2, _): (StatusCode, FaucetResponse) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(json!({ "address": w2 })),
    )
    .await;
    let (s3, err): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::POST,
        "/api/v1/faucet",
        Some(json!({ "address": w3 })),
    )
    .await;

    assert_eq!(s1, StatusCode::OK);
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(s3, StatusCode::TOO_MANY_REQUESTS);
    assert!(err.error.message.contains("rate limit"));
}

#[tokio::test]
async fn block_pagination_not_found_and_active_peers_handle() {
    let fx = setup_fixture(false, 0, 120);
    let app = build_router(fx.service.clone());

    // Drip to two distinct addresses to create blocks #1 and #2
    let w1 = Address::from_public_key(
        KeyPair::generate(SignatureAlgorithm::MlDsa87)
            .unwrap()
            .public_key(),
    )
    .to_bech32m(Network::Devnet)
    .unwrap();
    let w2 = Address::from_public_key(
        KeyPair::generate(SignatureAlgorithm::MlDsa87)
            .unwrap()
            .public_key(),
    )
    .to_bech32m(Network::Devnet)
    .unwrap();
    fx.service.request_faucet(&w1).unwrap();
    fx.service.request_faucet(&w2).unwrap();

    // Paginate from height 1 with limit 2 -> blocks [1, 0]
    let (st, page): (StatusCode, Vec<BlockSummaryDto>) = send_json(
        &app,
        Method::GET,
        "/api/v1/blocks?limit=2&from_height=1",
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page.len(), 2);
    assert_eq!(page[0].height, 1);
    assert_eq!(page[1].height, 0);

    // Nonexistent block height -> 404
    let (st, _): (StatusCode, ErrorEnvelope) =
        send_json(&app, Method::GET, "/api/v1/blocks/999", None).await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Nonexistent tx hash -> 404
    let missing_tx = "00".repeat(48);
    let (st, _): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/txs/{missing_tx}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Active peers handle wired cleanly into /api/v1/status
    fx.service.set_active_peers(4);
    let handle = fx.service.active_peers_handle();
    assert_eq!(handle.load(std::sync::atomic::Ordering::Relaxed), 4);
    let (st, status): (StatusCode, NetworkStatusDto) =
        send_json(&app, Method::GET, "/api/v1/status", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(status.active_peers, 4);
}

#[tokio::test]
async fn vesting_hybrid_vault_and_staking_rest_and_jsonrpc_endpoints() {
    use eleva_core::{StakingConfig, VestingSchedule, produce_block};
    use eleva_rpc::{HybridVaultDto, StakingOverviewDto, VestingDto};
    use eleva_storage::LedgerStore;

    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("extended_rpc.redb");
    let store = RedbLedgerStore::open_or_create(&db_path).expect("open redb");

    let validator_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x31; 32]).unwrap();
    let val2_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x32; 32]).unwrap();
    let founder_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x33; 32]).unwrap();
    let alice_kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[0x34; 32]).unwrap();
    let slh_kp = KeyPair::from_seed(SignatureAlgorithm::SlhDsaSha2_256s, &[0x35; 32]).unwrap();

    let val1_addr = Address::from_public_key(validator_kp.public_key());
    let val2_addr = Address::from_public_key(val2_kp.public_key());
    let founder_addr = Address::from_public_key(founder_kp.public_key());
    let alice_addr = Address::from_public_key(alice_kp.public_key());
    let slh_addr = Address::from_public_key(slh_kp.public_key());

    let val_alloc = 200_000 * BASE_UNITS_PER_ELV;
    let founder_alloc = 500_000 * BASE_UNITS_PER_ELV;
    let alice_alloc = MAX_SUPPLY_ATOMIC - 2 * val_alloc - founder_alloc;

    let genesis = GenesisConfig {
        chain_id: Network::Devnet.chain_id(),
        timestamp_ms: now_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![
            GenesisAllocation {
                address: val1_addr,
                amount: val_alloc,
                label: "val1".into(),
            },
            GenesisAllocation {
                address: val2_addr,
                amount: val_alloc,
                label: "val2".into(),
            },
            GenesisAllocation {
                address: founder_addr,
                amount: founder_alloc,
                label: "founder".into(),
            },
            GenesisAllocation {
                address: alice_addr,
                amount: alice_alloc,
                label: "alice".into(),
            },
        ],
    };

    let (genesis_block, genesis_state) = genesis.build_genesis().unwrap();
    store
        .commit_genesis(&genesis_block, &genesis_state, genesis.min_tx_fee)
        .unwrap();

    // Build persisted height-1 state containing a vesting schedule, a dual-signed Hybrid Quantum Vault,
    // and 2 active PoS validators with delegation.
    let mut state1 = genesis_state;
    state1.staking.config = StakingConfig {
        min_validator_stake: 50_000 * BASE_UNITS_PER_ELV,
        unbonding_blocks: 25,
        equivocation_slash_bps: 2_000,
    };
    state1
        .register_vesting_schedule(VestingSchedule {
            beneficiary: founder_addr,
            total_locked: 400_000 * BASE_UNITS_PER_ELV,
            start_height: 0,
            cliff_height: 10,
            end_height: 100,
        })
        .unwrap();
    let vault_id = state1
        .create_hybrid_vault(
            alice_addr,
            alice_addr,
            slh_addr,
            75_000 * BASE_UNITS_PER_ELV,
            5,
            1,
        )
        .unwrap();
    state1
        .stake_as_validator(val1_addr, validator_kp.public_key(), 100_000 * BASE_UNITS_PER_ELV, 1)
        .unwrap();
    state1
        .stake_as_validator(val2_addr, val2_kp.public_key(), 80_000 * BASE_UNITS_PER_ELV, 1)
        .unwrap();
    state1
        .delegate_stake(alice_addr, val1_addr, 20_000 * BASE_UNITS_PER_ELV, 1)
        .unwrap();

    let chain_cfg = eleva_core::ChainConfig {
        chain_id: genesis.chain_id,
        min_tx_fee: genesis.min_tx_fee,
    };
    let (block1, committed_state) = produce_block(
        &genesis_block.header,
        &state1,
        vec![],
        &validator_kp,
        genesis.timestamp_ms + 1_000,
        &chain_cfg,
    )
    .unwrap();
    store.commit_block(&block1, &committed_state).unwrap();

    let engine =
        SingleNodeEngine::initialize_or_load(store, &genesis, validator_kp.clone()).unwrap();
    let service = RpcService::new(engine, RpcConfig::new(Network::Devnet), None).unwrap();
    let app = build_router(service);

    let founder_bech32m = founder_addr.to_bech32m(Network::Devnet).unwrap();
    let alice_bech32m = alice_addr.to_bech32m(Network::Devnet).unwrap();
    let slh_bech32m = slh_addr.to_bech32m(Network::Devnet).unwrap();
    let vault_id_hex = vault_id.to_hex();

    // 1. GET /api/v1/vesting/{address} (height=1 < cliff=10 -> 0 vested, 400k locked, 100k spendable)
    let (st, vest): (StatusCode, VestingDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/vesting/{founder_bech32m}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vest.beneficiary_bech32m, founder_bech32m);
    assert_eq!(vest.total_locked_atomic, 400_000 * BASE_UNITS_PER_ELV);
    assert_eq!(vest.vested_atomic, 0);
    assert_eq!(vest.remaining_locked_atomic, 400_000 * BASE_UNITS_PER_ELV);
    assert_eq!(vest.spendable_atomic, 100_000 * BASE_UNITS_PER_ELV);
    assert_eq!(vest.cliff_height, 10);
    assert_eq!(vest.end_height, 100);
    assert_eq!(vest.current_height, 1);

    // Unvested address -> 404 Not Found
    let (st, _): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/vesting/{alice_bech32m}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 2. GET /api/v1/vaults & GET /api/v1/vaults/{id}
    let (st, vaults): (StatusCode, Vec<HybridVaultDto>) =
        send_json(&app, Method::GET, "/api/v1/vaults", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(vaults.len(), 1);
    assert_eq!(vaults[0].vault_id, vault_id_hex);
    assert_eq!(vaults[0].primary_mldsa_bech32m, alice_bech32m);
    assert_eq!(vaults[0].secondary_slhdsa_bech32m, slh_bech32m);
    assert_eq!(vaults[0].balance_atomic, 75_000 * BASE_UNITS_PER_ELV);
    assert_eq!(vaults[0].unlock_height, 5);
    assert!(!vaults[0].is_unlocked);

    let (st, single_vault): (StatusCode, HybridVaultDto) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/vaults/{vault_id_hex}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(single_vault, vaults[0]);

    let missing_vault_id = "11".repeat(48);
    let (st, _): (StatusCode, ErrorEnvelope) = send_json(
        &app,
        Method::GET,
        &format!("/api/v1/vaults/{missing_vault_id}"),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // 3. GET /api/v1/staking
    let (st, staking): (StatusCode, StakingOverviewDto) =
        send_json(&app, Method::GET, "/api/v1/staking", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(staking.active_validator_count, 2);
    assert_eq!(staking.min_validator_stake_atomic, 50_000 * BASE_UNITS_PER_ELV);
    assert_eq!(staking.unbonding_blocks, 25);
    assert_eq!(staking.equivocation_slash_bps, 2_000);
    assert_eq!(staking.total_staked_atomic, 200_000 * BASE_UNITS_PER_ELV);
    assert_eq!(staking.validators.len(), 2);

    // 4. Verify matching JSON-RPC 2.0 methods: eleva_getVesting, eleva_getVaults, eleva_getVault, eleva_getStaking
    let (st, r_vest): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "eleva_getVesting",
            "params": [founder_bech32m]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_vest: VestingDto = serde_json::from_value(r_vest.result.unwrap()).unwrap();
    assert_eq!(rpc_vest, vest);

    let (st, r_vaults): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "eleva_getVaults"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_vaults: Vec<HybridVaultDto> = serde_json::from_value(r_vaults.result.unwrap()).unwrap();
    assert_eq!(rpc_vaults, vaults);

    let (st, r_vault): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "eleva_getVault",
            "params": { "vault_id": vault_id_hex }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_vault: HybridVaultDto = serde_json::from_value(r_vault.result.unwrap()).unwrap();
    assert_eq!(rpc_vault, single_vault);

    let (st, r_staking): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 104,
            "method": "eleva_getStaking"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_staking: StakingOverviewDto = serde_json::from_value(r_staking.result.unwrap()).unwrap();
    assert_eq!(rpc_staking, staking);

    // 5. The listings are paginated and capped like the other list endpoints: a page narrows the
    //    returned records, while the staking totals still cover every validator.
    assert_eq!(staking.validator_count, 2);
    let (st, page): (StatusCode, StakingOverviewDto) =
        send_json(&app, Method::GET, "/api/v1/staking?limit=1&offset=1", None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(page.validators.len(), 1);
    assert_eq!(page.validators[0], staking.validators[1]);
    assert_eq!(page.validator_count, 2);
    assert_eq!(page.total_staked_atomic, staking.total_staked_atomic);
    assert_eq!(page.active_validator_count, staking.active_validator_count);

    let (st, past_end): (StatusCode, Vec<HybridVaultDto>) =
        send_json(&app, Method::GET, "/api/v1/vaults?offset=1", None).await;
    assert_eq!(st, StatusCode::OK);
    assert!(past_end.is_empty());

    let (st, r_empty): (StatusCode, JsonRpcResponse) = send_json(
        &app,
        Method::POST,
        "/rpc",
        Some(json!({
            "jsonrpc": "2.0",
            "id": 105,
            "method": "eleva_getVaults",
            "params": { "limit": 0 }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let rpc_empty: Vec<HybridVaultDto> = serde_json::from_value(r_empty.result.unwrap()).unwrap();
    assert!(rpc_empty.is_empty());
}
