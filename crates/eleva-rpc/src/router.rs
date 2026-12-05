use crate::dto::{
    AccountDto, BlockDetailDto, BlockSummaryDto, FaucetRequest, FaucetResponse, HealthDto,
    HybridVaultDto, JsonRpcRequest, JsonRpcResponse, MempoolDto, NetworkStatusDto,
    StakingOverviewDto, SubmitTxRequest, SubmitTxResponse, TransactionDto, VestingDto,
};
use crate::error::{JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR, RpcError};
use crate::service::RpcService;
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use eleva_crypto::Network;
use serde::Deserialize;
use serde_json::Value;
use std::future::Future;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;
use tracing::{debug, warn};

/// Maximum HTTP request body size accepted by RPC endpoints (64 KiB DoS bound).
pub const MAX_RPC_BODY_BYTES: usize = 64 * 1024;

/// Default page size for block and recent-transaction REST queries.
const DEFAULT_LIST_LIMIT: usize = 20;

/// Default limit for pending transactions returned by mempool queries.
const DEFAULT_MEMPOOL_LIMIT: usize = 50;

#[derive(Debug, Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
    from_height: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
}

/// Builds the Axum 0.8 router exposing Project Eleva's REST API, JSON-RPC 2.0 endpoint,
/// devnet/testnet faucet, and live WebSocket event stream.
pub fn build_router(service: RpcService) -> Router {
    Router::new()
        .route("/health", get(get_health))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/blocks", get(get_blocks))
        .route("/api/v1/blocks/{id}", get(get_block_by_id))
        .route("/api/v1/txs/recent", get(get_recent_txs))
        .route("/api/v1/txs/{txid}", get(get_tx_by_id))
        .route("/api/v1/address/{address}", get(get_account))
        .route("/api/v1/vesting/{address}", get(get_vesting))
        .route("/api/v1/vaults", get(get_vaults))
        .route("/api/v1/vaults/{id}", get(get_vault_by_id))
        .route("/api/v1/staking", get(get_staking))
        .route("/api/v1/mempool", get(get_mempool))
        .route("/api/v1/tx/submit", post(post_submit_tx))
        .route("/api/v1/faucet", post(post_faucet))
        .route("/api/v1/dev/seal", post(post_dev_seal))
        .route("/rpc", post(post_jsonrpc))
        .route("/ws", get(ws_upgrade))
        .layer(DefaultBodyLimit::max(MAX_RPC_BODY_BYTES))
        .layer(CorsLayer::permissive())
        .with_state(service)
}

/// Binds a TCP listener at `addr` and serves the Eleva RPC/WS router until error or process exit.
pub async fn serve(addr: SocketAddr, service: RpcService) -> Result<(), RpcError> {
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, build_router(service)).await?;
    Ok(())
}

/// Binds a TCP listener at `addr` and serves the Eleva RPC/WS router until `shutdown` resolves.
pub async fn serve_with_shutdown<F>(
    addr: SocketAddr,
    service: RpcService,
    shutdown: F,
) -> Result<(), RpcError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, build_router(service))
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}

async fn run_blocking<T, F>(f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RpcError> + Send + 'static,
{
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| RpcError::Internal(format!("blocking RPC worker failed: {e}")))?
}

async fn get_health(State(service): State<RpcService>) -> Result<Json<HealthDto>, RpcError> {
    let dto = run_blocking(move || service.health()).await?;
    Ok(Json(dto))
}

async fn get_status(State(service): State<RpcService>) -> Result<Json<NetworkStatusDto>, RpcError> {
    let dto = run_blocking(move || service.status()).await?;
    Ok(Json(dto))
}

async fn get_blocks(
    State(service): State<RpcService>,
    Query(query): Query<BlocksQuery>,
) -> Result<Json<Vec<BlockSummaryDto>>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    let from_height = query.from_height;
    let blocks = run_blocking(move || service.latest_blocks(limit, from_height)).await?;
    Ok(Json(blocks))
}

async fn get_block_by_id(
    State(service): State<RpcService>,
    Path(id): Path<String>,
) -> Result<Json<BlockDetailDto>, RpcError> {
    let detail = run_blocking(move || service.block_by_id(&id)).await?;
    Ok(Json(detail))
}

async fn get_recent_txs(
    State(service): State<RpcService>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<TransactionDto>>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    let txs = run_blocking(move || service.recent_transactions(limit)).await?;
    Ok(Json(txs))
}

async fn get_tx_by_id(
    State(service): State<RpcService>,
    Path(txid): Path<String>,
) -> Result<Json<TransactionDto>, RpcError> {
    let tx = run_blocking(move || service.transaction_by_id(&txid)).await?;
    Ok(Json(tx))
}

async fn get_account(
    State(service): State<RpcService>,
    Path(address): Path<String>,
) -> Result<Json<AccountDto>, RpcError> {
    let acct = run_blocking(move || service.account_by_address(&address)).await?;
    Ok(Json(acct))
}

async fn get_mempool(
    State(service): State<RpcService>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<MempoolDto>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_MEMPOOL_LIMIT);
    let view = run_blocking(move || service.mempool_view(limit)).await?;
    Ok(Json(view))
}

async fn post_submit_tx(
    State(service): State<RpcService>,
    Json(req): Json<SubmitTxRequest>,
) -> Result<Json<SubmitTxResponse>, RpcError> {
    let res = run_blocking(move || service.submit_raw_tx_hex(&req.raw_tx_hex)).await?;
    Ok(Json(res))
}

async fn post_faucet(
    State(service): State<RpcService>,
    Json(req): Json<FaucetRequest>,
) -> Result<Json<FaucetResponse>, RpcError> {
    let res = run_blocking(move || service.request_faucet(&req.address)).await?;
    Ok(Json(res))
}

async fn post_dev_seal(
    State(service): State<RpcService>,
) -> Result<Json<Option<BlockSummaryDto>>, RpcError> {
    if service.network() == Network::MainnetReserved {
        return Err(RpcError::FaucetDisabled(
            "manual dev block sealing is disabled on MainnetReserved".into(),
        ));
    }
    let res = run_blocking(move || service.seal_pending_block()).await?;
    Ok(Json(res))
}

async fn get_vesting(
    State(service): State<RpcService>,
    Path(address): Path<String>,
) -> Result<Json<VestingDto>, RpcError> {
    let dto = run_blocking(move || service.vesting_by_address(&address)).await?;
    Ok(Json(dto))
}

async fn get_vaults(
    State(service): State<RpcService>,
) -> Result<Json<Vec<HybridVaultDto>>, RpcError> {
    let dto = run_blocking(move || service.list_vaults()).await?;
    Ok(Json(dto))
}

async fn get_vault_by_id(
    State(service): State<RpcService>,
    Path(id): Path<String>,
) -> Result<Json<HybridVaultDto>, RpcError> {
    let dto = run_blocking(move || service.vault_by_id(&id)).await?;
    Ok(Json(dto))
}

async fn get_staking(
    State(service): State<RpcService>,
) -> Result<Json<StakingOverviewDto>, RpcError> {
    let dto = run_blocking(move || service.staking_overview()).await?;
    Ok(Json(dto))
}

async fn post_jsonrpc(State(service): State<RpcService>, body: Bytes) -> Json<JsonRpcResponse> {
    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(err) => {
            return Json(JsonRpcResponse::err(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("parse error: {err}"),
            ));
        }
    };

    if req.jsonrpc != "2.0" {
        return Json(JsonRpcResponse::err(
            req.id,
            JSONRPC_INVALID_REQUEST,
            format!("unsupported jsonrpc version '{}'; expected '2.0'", req.jsonrpc),
        ));
    }

    let id = req.id.clone();
    let outcome = run_blocking(move || dispatch_jsonrpc(&service, &req.method, &req.params)).await;
    match outcome {
        Ok(val) => Json(JsonRpcResponse::ok(id, val)),
        Err(err) => Json(JsonRpcResponse::err(id, err.jsonrpc_code(), err.to_string())),
    }
}

fn dispatch_jsonrpc(service: &RpcService, method: &str, params: &Value) -> Result<Value, RpcError> {
    match method {
        "eleva_getStatus" => to_json(service.status()?),
        "eleva_getBlockByHeight" => {
            let height = extract_u64_param(params, "height")?;
            to_json(service.block_by_height(height)?)
        }
        "eleva_getBlockByHash" => {
            let hash = extract_string_param(params, &["hash", "block_hash"])?;
            to_json(service.block_by_hash(&hash)?)
        }
        "eleva_getTransaction" => {
            let txid = extract_string_param(params, &["tx_id", "txid", "hash"])?;
            to_json(service.transaction_by_id(&txid)?)
        }
        "eleva_getAccount" => {
            let addr = extract_string_param(params, &["address"])?;
            to_json(service.account_by_address(&addr)?)
        }
        "eleva_getVesting" => {
            let addr = extract_string_param(params, &["address"])?;
            to_json(service.vesting_by_address(&addr)?)
        }
        "eleva_getVaults" => to_json(service.list_vaults()?),
        "eleva_getVault" => {
            let id = extract_string_param(params, &["vault_id", "id"])?;
            to_json(service.vault_by_id(&id)?)
        }
        "eleva_getStaking" => to_json(service.staking_overview()?),
        "eleva_getMempool" => {
            let limit = extract_optional_usize_param(params, "limit")?.unwrap_or(DEFAULT_MEMPOOL_LIMIT);
            to_json(service.mempool_view(limit)?)
        }
        "eleva_sendRawTransaction" => {
            let raw_hex = extract_string_param(params, &["raw_tx_hex", "raw_tx", "tx"])?;
            to_json(service.submit_raw_tx_hex(&raw_hex)?)
        }
        "eleva_requestFaucet" => {
            let addr = extract_string_param(params, &["address"])?;
            to_json(service.request_faucet(&addr)?)
        }
        "eleva_sealBlock" => {
            if service.network() == Network::MainnetReserved {
                return Err(RpcError::FaucetDisabled(
                    "manual block sealing is disabled on MainnetReserved".into(),
                ));
            }
            to_json(service.seal_pending_block()?)
        }
        other => Err(RpcError::MethodNotFound(format!(
            "unknown JSON-RPC method '{other}'"
        ))),
    }
}

fn to_json<T: serde::Serialize>(val: T) -> Result<Value, RpcError> {
    serde_json::to_value(val)
        .map_err(|e| RpcError::Internal(format!("failed to serialize RPC response: {e}")))
}

fn extract_string_param(params: &Value, keys: &[&str]) -> Result<String, RpcError> {
    match params {
        Value::String(s) => Ok(s.clone()),
        Value::Array(arr) => match arr.first() {
            Some(Value::String(s)) => Ok(s.clone()),
            _ => Err(RpcError::BadRequest(format!(
                "expected string parameter '{}' in params array",
                keys.first().copied().unwrap_or("param")
            ))),
        },
        Value::Object(map) => {
            for key in keys {
                if let Some(Value::String(s)) = map.get(*key) {
                    return Ok(s.clone());
                }
            }
            Err(RpcError::BadRequest(format!(
                "missing string parameter '{}'",
                keys.first().copied().unwrap_or("param")
            )))
        }
        _ => Err(RpcError::BadRequest(format!(
            "invalid params for '{}'",
            keys.first().copied().unwrap_or("param")
        ))),
    }
}

fn extract_u64_param(params: &Value, key: &str) -> Result<u64, RpcError> {
    let candidate = match params {
        Value::Number(_) | Value::String(_) => Some(params),
        Value::Array(arr) => arr.first(),
        Value::Object(map) => map.get(key),
        _ => None,
    };
    match candidate {
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| RpcError::BadRequest(format!("parameter '{key}' must be a valid u64"))),
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| RpcError::BadRequest(format!("parameter '{key}' must be a valid u64"))),
        _ => Err(RpcError::BadRequest(format!(
            "missing integer parameter '{key}'"
        ))),
    }
}

fn extract_optional_usize_param(params: &Value, key: &str) -> Result<Option<usize>, RpcError> {
    match params {
        Value::Null => Ok(None),
        Value::Array(arr) if arr.is_empty() => Ok(None),
        Value::Object(map) if !map.contains_key(key) => Ok(None),
        _ => {
            let v = extract_u64_param(params, key)?;
            let parsed = usize::try_from(v)
                .map_err(|_| RpcError::BadRequest(format!("parameter '{key}' out of range")))?;
            Ok(Some(parsed))
        }
    }
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(service): State<RpcService>,
) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_ws_connection(socket, service))
}

async fn handle_ws_connection(mut socket: WebSocket, service: RpcService) {
    let mut rx = service.subscribe_events();
    loop {
        tokio::select! {
            event = rx.recv() => {
                match event {
                    Ok(chain_event) => {
                        match serde_json::to_string(&chain_event) {
                            Ok(payload) => {
                                if socket.send(Message::Text(payload.into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                warn!("failed to serialize WebSocket ChainEvent: {err}");
                            }
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        debug!("WebSocket subscriber lagged by {skipped} chain events");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    Some(Ok(_)) => {}
                }
            }
        }
    }
}
