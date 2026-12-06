//! Regression tests for the RPC hardening fixes: per-client budgets, faucet caps, trusted-proxy
//! client identification, CORS / cross-origin write blocking, dev-endpoint gating, WebSocket
//! caps and bounded/paginated reads.

use axum::body::{Body, to_bytes};
use axum::extract::ConnectInfo;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use eleva_consensus::SingleNodeEngine;
use eleva_core::{
    BASE_UNITS_PER_ELV, CanonicalCodec, DEFAULT_MIN_TX_FEE, GenesisAllocation, GenesisConfig,
    MAX_SUPPLY_ATOMIC, UnsignedTransaction,
};
use eleva_crypto::{Address, KeyPair, Network, SignatureAlgorithm};
use eleva_mempool::{Mempool, MempoolConfig};
use eleva_rpc::{
    AccountDto, BlockSummaryDto, CorsOrigins, FaucetConfig, IpCidr, JSONRPC_FORBIDDEN,
    JsonRpcResponse, NetworkStatusDto, RpcConfig, RpcServerConfig, RpcService, TransactionDto,
    build_router, build_router_with_config, serve_listener,
};
use eleva_storage::RedbLedgerStore;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;

struct Fixture {
    _tmp: TempDir,
    service: RpcService,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn genesis_for(network: Network, faucet_addr: Address) -> GenesisConfig {
    GenesisConfig {
        chain_id: network.chain_id(),
        timestamp_ms: now_ms(),
        min_tx_fee: DEFAULT_MIN_TX_FEE,
        allocations: vec![GenesisAllocation {
            address: faucet_addr,
            amount: MAX_SUPPLY_ATOMIC,
            label: "Faucet Treasury".into(),
        }],
    }
}

fn fixture(network: Network, cooldown_secs: u64, tweak: impl FnOnce(&mut RpcConfig)) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let store = RedbLedgerStore::open_or_create(tmp.path().join("ledger.redb")).unwrap();
    let validator_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let faucet_addr = Address::from_public_key(faucet_kp.public_key());
    let engine = SingleNodeEngine::initialize_or_load(
        store,
        &genesis_for(network, faucet_addr),
        validator_kp,
    )
    .unwrap();
    let mut cfg = RpcConfig::new(network);
    tweak(&mut cfg);
    let service = RpcService::new(
        engine,
        cfg,
        Some(FaucetConfig {
            keypair: faucet_kp,
            drip_amount: 100 * BASE_UNITS_PER_ELV,
            cooldown_secs,
        }),
    )
    .unwrap();
    Fixture { _tmp: tmp, service }
}

fn fresh_address(network: Network) -> String {
    Address::from_public_key(
        KeyPair::generate(SignatureAlgorithm::MlDsa87)
            .unwrap()
            .public_key(),
    )
    .to_bech32m(network)
    .unwrap()
}

/// A transaction that decodes fine but is rejected by the mempool (unfunded sender).
fn decodable_but_unfunded_tx_hex() -> String {
    let kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    let sender = Address::from_public_key(kp.public_key());
    let tx = UnsignedTransaction::new_transfer(
        Network::Devnet.chain_id(),
        sender,
        sender,
        1,
        DEFAULT_MIN_TX_FEE,
        0,
        Vec::new(),
        SignatureAlgorithm::MlDsa87,
    )
    .unwrap()
    .sign(&kp)
    .unwrap();
    hex::encode(tx.encode_canonical().unwrap())
}

struct Call<'a> {
    method: Method,
    uri: &'a str,
    body: Option<Value>,
    peer: Option<&'a str>,
    headers: Vec<(&'a str, &'a str)>,
}

impl<'a> Call<'a> {
    fn get(uri: &'a str) -> Self {
        Self {
            method: Method::GET,
            uri,
            body: None,
            peer: None,
            headers: Vec::new(),
        }
    }

    fn post(uri: &'a str, body: Value) -> Self {
        Self {
            method: Method::POST,
            uri,
            body: Some(body),
            peer: None,
            headers: Vec::new(),
        }
    }

    fn from(mut self, peer: &'a str) -> Self {
        self.peer = Some(peer);
        self
    }

    fn header(mut self, name: &'a str, value: &'a str) -> Self {
        self.headers.push((name, value));
        self
    }

    async fn send(self, app: &axum::Router) -> (StatusCode, HeaderMap, Value) {
        let mut builder = Request::builder().method(self.method).uri(self.uri);
        for (k, v) in &self.headers {
            builder = builder.header(*k, *v);
        }
        let body = match self.body {
            Some(v) => {
                builder = builder.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).unwrap())
            }
            None => Body::empty(),
        };
        let mut req = builder.body(body).unwrap();
        if let Some(peer) = self.peer {
            let ip = IpAddr::from_str(peer).unwrap();
            req.extensions_mut()
                .insert(ConnectInfo(SocketAddr::new(ip, 40_000)));
        }
        let resp = app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        let bytes = to_bytes(resp.into_body(), 4 * 1024 * 1024).await.unwrap();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }
}

#[tokio::test]
async fn junk_from_one_client_cannot_lock_out_tx_submission_for_others() {
    let fx = fixture(Network::Devnet, 60, |c| c.max_write_requests_per_min = 2);
    let app = build_router(fx.service.clone());

    // Malformed submissions are rejected before any budget is charged.
    for _ in 0..10 {
        let (st, _, _) = Call::post("/api/v1/tx/submit", json!({ "raw_tx_hex": "zz" }))
            .from("198.51.100.1")
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }

    // Decodable submissions are charged to the submitting client only.
    let raw = decodable_but_unfunded_tx_hex();
    for _ in 0..2 {
        let (st, _, _) = Call::post("/api/v1/tx/submit", json!({ "raw_tx_hex": raw }))
            .from("198.51.100.1")
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, hdrs, body) = Call::post("/api/v1/tx/submit", json!({ "raw_tx_hex": raw }))
        .from("198.51.100.1")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert!(hdrs.contains_key(header::RETRY_AFTER));

    let (st, _, _) = Call::post("/api/v1/tx/submit", json!({ "raw_tx_hex": raw }))
        .from("198.51.100.2")
        .send(&app)
        .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "another client keeps its own budget"
    );

    // The faucet has a separate budget: exhausting tx submission does not block it.
    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .from("198.51.100.1")
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn faucet_cooldown_applies_per_client_and_per_address() {
    let fx = fixture(Network::Devnet, 60, |_| {});
    let app = build_router(fx.service.clone());
    let a1 = fresh_address(Network::Devnet);
    let a2 = fresh_address(Network::Devnet);

    let (st, _, _) = Call::post("/api/v1/faucet", json!({ "address": a1 }))
        .from("198.51.100.10")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::OK);

    // Same client, fresh address: refused (fresh addresses no longer drain the faucet).
    let (st, _, body) = Call::post("/api/v1/faucet", json!({ "address": a2 }))
        .from("198.51.100.10")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(body.to_string().contains("cooldown"));

    // Different client, address already funded: refused.
    let (st, _, _) = Call::post("/api/v1/faucet", json!({ "address": a1 }))
        .from("198.51.100.11")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // Different client, fresh address: served.
    let (st, _, _) = Call::post("/api/v1/faucet", json!({ "address": a2 }))
        .from("198.51.100.11")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn faucet_daily_cap_is_global() {
    let fx = fixture(Network::Devnet, 0, |c| c.max_faucet_drips_per_day = 2);
    let app = build_router(fx.service.clone());
    for (i, peer) in ["198.51.100.20", "198.51.100.21"].iter().enumerate() {
        let (st, _, body) = Call::post(
            "/api/v1/faucet",
            json!({ "address": fresh_address(Network::Devnet) }),
        )
        .from(peer)
        .send(&app)
        .await;
        assert_eq!(st, StatusCode::OK, "drip {i}: {body}");
    }
    let (st, hdrs, body) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .from("198.51.100.22")
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    assert!(body.to_string().contains("daily cap"), "{body}");
    assert!(hdrs.contains_key(header::RETRY_AFTER));
}

#[tokio::test]
async fn faucet_request_budget_charged_after_address_validation() {
    let fx = fixture(Network::Devnet, 0, |c| c.max_faucet_requests_per_min = 1);
    let app = build_router(fx.service.clone());
    for _ in 0..5 {
        let (st, _, _) = Call::post("/api/v1/faucet", json!({ "address": "not-an-address" }))
            .from("198.51.100.30")
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .from("198.51.100.30")
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .from("198.51.100.30")
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn forwarded_for_is_honoured_only_from_trusted_proxies() {
    let fx = fixture(Network::Devnet, 60, |_| {});
    let cfg = RpcServerConfig {
        trusted_proxies: vec![IpCidr::from_str("10.9.9.9").unwrap()],
        ..RpcServerConfig::default()
    };
    let app = build_router_with_config(fx.service.clone(), &cfg);

    // Behind the trusted proxy, each forwarded client is identified separately.
    for client in ["198.51.100.40", "198.51.100.41"] {
        let (st, _, body) = Call::post(
            "/api/v1/faucet",
            json!({ "address": fresh_address(Network::Devnet) }),
        )
        .from("10.9.9.9")
        .header("x-forwarded-for", client)
        .send(&app)
        .await;
        assert_eq!(st, StatusCode::OK, "{client}: {body}");
    }

    // A direct (untrusted) peer cannot dodge its cooldown by forging X-Forwarded-For.
    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .from("203.0.113.5")
    .header("x-forwarded-for", "198.51.100.42")
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .from("203.0.113.5")
    .header("x-forwarded-for", "198.51.100.43")
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn request_budget_limits_reads_per_client() {
    let fx = fixture(Network::Devnet, 60, |_| {});
    let cfg = RpcServerConfig {
        max_requests_per_min: 3,
        ..RpcServerConfig::default()
    };
    let app = build_router_with_config(fx.service.clone(), &cfg);
    for _ in 0..3 {
        let (st, _, _) = Call::get("/api/v1/status")
            .from("198.51.100.50")
            .send(&app)
            .await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st, _, _) = Call::get("/api/v1/status")
        .from("198.51.100.50")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    let (st, _, _) = Call::get("/api/v1/status")
        .from("198.51.100.51")
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn cors_allows_reads_from_any_origin_but_writes_only_from_configured_origins() {
    let fx = fixture(Network::Devnet, 0, |_| {});
    let app = build_router(fx.service.clone());
    let evil = "https://evil.example";

    // Public reads stay usable from any web origin.
    let (st, hdrs, _) = Call::get("/health").header("origin", evil).send(&app).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(), evil);

    // Preflight for a write from an unlisted origin gets no CORS grant.
    let (_, hdrs, _) = Call {
        method: Method::OPTIONS,
        uri: "/api/v1/faucet",
        body: None,
        peer: None,
        headers: vec![
            ("origin", evil),
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "content-type"),
        ],
    }
    .send(&app)
    .await;
    assert!(hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());

    // "Simple" cross-origin writes that skip preflight are refused outright.
    let req = Request::builder()
        .method(Method::POST)
        .uri("/rpc")
        .header("origin", evil)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(
            json!({"jsonrpc":"2.0","id":1,"method":"eleva_sealBlock"}).to_string(),
        ))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .header("origin", evil)
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Non-browser clients (no Origin header) are unaffected.
    let (st, _, _) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::OK);

    // A configured explorer origin may write.
    let explorer = "https://explorer.example";
    let cfg = RpcServerConfig {
        cors_write_origins: CorsOrigins::List(vec![explorer.into()]),
        ..RpcServerConfig::default()
    };
    let app = build_router_with_config(fx.service.clone(), &cfg);
    let (_, hdrs, _) = Call {
        method: Method::OPTIONS,
        uri: "/api/v1/faucet",
        body: None,
        peer: None,
        headers: vec![
            ("origin", explorer),
            ("access-control-request-method", "POST"),
            ("access-control-request-headers", "content-type"),
        ],
    }
    .send(&app)
    .await;
    assert_eq!(
        hdrs.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
        explorer
    );
    let (st, _, body) = Call::post(
        "/api/v1/faucet",
        json!({ "address": fresh_address(Network::Devnet) }),
    )
    .header("origin", explorer)
    .send(&app)
    .await;
    assert_eq!(st, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn loopback_origins_may_write_by_default_but_lookalikes_may_not() {
    let fx = fixture(Network::Devnet, 0, |_| {});
    let app = build_router(fx.service.clone());

    // A local explorer (`npm run dev` on :3000) can use the faucet without configuration.
    for origin in ["http://127.0.0.1:3000", "http://localhost:3000"] {
        let (st, _, body) = Call::post(
            "/api/v1/faucet",
            json!({ "address": fresh_address(Network::Devnet) }),
        )
        .header("origin", origin)
        .send(&app)
        .await;
        assert_eq!(st, StatusCode::OK, "{origin}: {body}");
    }

    // Hostnames that merely start with a loopback name are ordinary remote origins.
    for origin in [
        "http://localhost.evil.example:3000",
        "http://127.0.0.1.evil.example",
    ] {
        let (st, _, _) = Call::post(
            "/api/v1/faucet",
            json!({ "address": fresh_address(Network::Devnet) }),
        )
        .header("origin", origin)
        .send(&app)
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{origin}");
    }
}

async fn seal_via_rest_and_jsonrpc(app: &axum::Router) -> (StatusCode, Option<i32>) {
    let (st, _, _) = Call {
        method: Method::POST,
        uri: "/api/v1/dev/seal",
        body: None,
        peer: None,
        headers: vec![],
    }
    .send(app)
    .await;
    let (_, _, body) = Call::post(
        "/rpc",
        json!({"jsonrpc":"2.0","id":1,"method":"eleva_sealBlock"}),
    )
    .send(app)
    .await;
    let resp: JsonRpcResponse = serde_json::from_value(body).unwrap();
    (st, resp.error.map(|e| e.code))
}

#[tokio::test]
async fn dev_endpoints_are_off_by_default_outside_single_node_devnet() {
    // Single-node Devnet: on by default.
    let fx = fixture(Network::Devnet, 0, |_| {});
    let (st, err) = seal_via_rest_and_jsonrpc(&build_router(fx.service.clone())).await;
    assert_eq!((st, err), (StatusCode::OK, None));

    // ...but can be switched off explicitly.
    let off = RpcServerConfig {
        dev_endpoints: Some(false),
        ..RpcServerConfig::default()
    };
    let (st, err) =
        seal_via_rest_and_jsonrpc(&build_router_with_config(fx.service.clone(), &off)).await;
    assert_eq!((st, err), (StatusCode::FORBIDDEN, Some(JSONRPC_FORBIDDEN)));

    // Single-node Testnet: off by default, on only when explicitly enabled.
    let fx = fixture(Network::Testnet, 0, |_| {});
    let (st, err) = seal_via_rest_and_jsonrpc(&build_router(fx.service.clone())).await;
    assert_eq!((st, err), (StatusCode::FORBIDDEN, Some(JSONRPC_FORBIDDEN)));
    let on = RpcServerConfig {
        dev_endpoints: Some(true),
        ..RpcServerConfig::default()
    };
    let (st, err) =
        seal_via_rest_and_jsonrpc(&build_router_with_config(fx.service.clone(), &on)).await;
    assert_eq!((st, err), (StatusCode::OK, None));
}

#[tokio::test]
async fn dev_endpoints_are_off_by_default_in_bft_mode() {
    let tmp = tempfile::tempdir().unwrap();
    let db = tmp.path().join("ledger.redb");
    let faucet_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap();
    {
        let store = RedbLedgerStore::open_or_create(&db).unwrap();
        let engine = SingleNodeEngine::initialize_or_load(
            store,
            &genesis_for(
                Network::Devnet,
                Address::from_public_key(faucet_kp.public_key()),
            ),
            KeyPair::generate(SignatureAlgorithm::MlDsa87).unwrap(),
        )
        .unwrap();
        drop(engine);
    }
    let store = Arc::new(RedbLedgerStore::open_existing(&db).unwrap());
    let mempool = Arc::new(RwLock::new(Mempool::new(MempoolConfig::new(
        Network::Devnet.chain_id(),
    ))));
    let service =
        RpcService::new_bft(store, mempool, RpcConfig::new(Network::Devnet), None, None).unwrap();
    assert!(!service.is_single_node());
    let (st, err) = seal_via_rest_and_jsonrpc(&build_router(service)).await;
    assert_eq!((st, err), (StatusCode::FORBIDDEN, Some(JSONRPC_FORBIDDEN)));
}

#[tokio::test]
async fn status_is_served_from_tip_keyed_cache_and_follows_new_blocks() {
    let fx = fixture(Network::Devnet, 0, |_| {});
    let app = build_router(fx.service.clone());
    let (_, _, s0) = Call::get("/api/v1/status").send(&app).await;
    let s0: NetworkStatusDto = serde_json::from_value(s0).unwrap();
    let (_, _, s0b) = Call::get("/api/v1/status").send(&app).await;
    let s0b: NetworkStatusDto = serde_json::from_value(s0b).unwrap();
    assert_eq!(s0.tip_hash, s0b.tip_hash);
    assert_eq!(s0.state_root, s0b.state_root);
    assert_eq!(s0.circulating_supply_atomic, s0b.circulating_supply_atomic);

    fx.service
        .request_faucet(&fresh_address(Network::Devnet))
        .unwrap();
    let (_, _, s1) = Call::get("/api/v1/status").send(&app).await;
    let s1: NetworkStatusDto = serde_json::from_value(s1).unwrap();
    assert_eq!(s1.tip_height, 1);
    assert_ne!(s1.tip_hash, s0.tip_hash);
    let (_, _, blocks) = Call::get("/api/v1/blocks?limit=1").send(&app).await;
    let blocks: Vec<BlockSummaryDto> = serde_json::from_value(blocks).unwrap();
    assert_eq!(
        s1.state_root, blocks[0].state_root,
        "cache refreshed with the new tip"
    );
    assert_eq!(s1.tip_hash, blocks[0].hash);
}

#[tokio::test]
async fn account_history_is_capped_and_paginated() {
    let fx = fixture(Network::Devnet, 0, |_| {});
    let app = build_router(fx.service.clone());
    let addr = fresh_address(Network::Devnet);
    let mut drips = Vec::new();
    for _ in 0..3 {
        drips.push(fx.service.request_faucet(&addr).unwrap().tx_id);
    }

    let (st, _, page1) = Call::get(&format!("/api/v1/address/{addr}?limit=2"))
        .send(&app)
        .await;
    assert_eq!(st, StatusCode::OK);
    let page1: AccountDto = serde_json::from_value(page1).unwrap();
    assert_eq!(page1.confirmed_tx_count, 3);
    let ids1: Vec<_> = page1
        .confirmed_txs
        .iter()
        .map(|t| t.tx_id.clone())
        .collect();
    assert_eq!(
        ids1,
        vec![drips[2].clone(), drips[1].clone()],
        "newest first"
    );

    let uri = format!("/api/v1/address/{addr}?limit=2&offset=2");
    let (_, _, page2) = Call::get(&uri).send(&app).await;
    let page2: AccountDto = serde_json::from_value(page2).unwrap();
    let ids2: Vec<_> = page2
        .confirmed_txs
        .iter()
        .map(|t| t.tx_id.clone())
        .collect();
    assert_eq!(ids2, vec![drips[0].clone()]);

    // Oversized limits are capped.
    let uri = format!("/api/v1/address/{addr}?limit=100000");
    let (st, _, _) = Call::get(&uri).send(&app).await;
    assert_eq!(st, StatusCode::OK);

    // JSON-RPC accepts the same paging parameters.
    let (_, _, body) = Call::post(
        "/rpc",
        json!({"jsonrpc":"2.0","id":1,"method":"eleva_getAccount",
               "params":{"address": addr, "limit": 1, "offset": 1}}),
    )
    .send(&app)
    .await;
    let resp: JsonRpcResponse = serde_json::from_value(body).unwrap();
    let acct: AccountDto = serde_json::from_value(resp.result.unwrap()).unwrap();
    assert_eq!(acct.confirmed_txs.len(), 1);
    assert_eq!(acct.confirmed_txs[0].tx_id, drips[1]);
}

#[tokio::test]
async fn recent_transactions_can_page_back_by_height() {
    let fx = fixture(Network::Devnet, 0, |_| {});
    let app = build_router(fx.service.clone());
    for _ in 0..3 {
        fx.service
            .request_faucet(&fresh_address(Network::Devnet))
            .unwrap();
    }
    let (_, _, all) = Call::get("/api/v1/txs/recent?limit=10").send(&app).await;
    let all: Vec<TransactionDto> = serde_json::from_value(all).unwrap();
    assert_eq!(all.len(), 3);
    let (_, _, older) = Call::get("/api/v1/txs/recent?limit=10&from_height=2")
        .send(&app)
        .await;
    let older: Vec<TransactionDto> = serde_json::from_value(older).unwrap();
    assert_eq!(older.len(), 2);
    assert!(older.iter().all(|t| t.block_height.unwrap() <= 2));
}

#[tokio::test]
async fn storage_requests_fail_fast_with_503_when_workers_are_exhausted() {
    let fx = fixture(Network::Devnet, 0, |_| {});
    let cfg = RpcServerConfig {
        max_concurrent_requests: 0,
        ..RpcServerConfig::default()
    };
    let app = build_router_with_config(fx.service.clone(), &cfg);
    let (st, _, body) = Call::get("/api/v1/status").send(&app).await;
    assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

fn ws_handshake(addr: SocketAddr) -> (TcpStream, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "GET /ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).unwrap() == 0 {
            break;
        }
        buf.push(byte[0]);
    }
    (stream, String::from_utf8_lossy(&buf).into_owned())
}

#[tokio::test]
async fn websocket_connections_are_capped_globally_and_per_client() {
    let fx = fixture(Network::Devnet, 0, |_| {});

    // Per-client cap (all test connections come from 127.0.0.1).
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = RpcServerConfig {
        max_ws_connections: 10,
        max_ws_connections_per_client: 1,
        ..RpcServerConfig::default()
    };
    let server = tokio::spawn(serve_listener(
        listener,
        fx.service.clone(),
        cfg,
        std::future::pending(),
    ));
    let (first, second) = tokio::task::spawn_blocking(move || {
        let (s1, h1) = ws_handshake(addr);
        let (_s2, h2) = ws_handshake(addr);
        drop(s1);
        (h1, h2)
    })
    .await
    .unwrap();
    assert!(first.starts_with("HTTP/1.1 101"), "{first}");
    assert!(second.starts_with("HTTP/1.1 429"), "{second}");
    server.abort();

    // Global cap.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cfg = RpcServerConfig {
        max_ws_connections: 1,
        ..RpcServerConfig::default()
    };
    let server = tokio::spawn(serve_listener(
        listener,
        fx.service.clone(),
        cfg,
        std::future::pending(),
    ));
    let (first, second) = tokio::task::spawn_blocking(move || {
        let (s1, h1) = ws_handshake(addr);
        let (_s2, h2) = ws_handshake(addr);
        drop(s1);
        (h1, h2)
    })
    .await
    .unwrap();
    assert!(first.starts_with("HTTP/1.1 101"), "{first}");
    assert!(second.starts_with("HTTP/1.1 503"), "{second}");
    server.abort();
}
