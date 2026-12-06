use crate::dto::{
    AccountDto, BlockDetailDto, BlockSummaryDto, FaucetRequest, FaucetResponse, HealthDto,
    HybridVaultDto, JsonRpcRequest, JsonRpcResponse, MempoolDto, NetworkStatusDto,
    StakingOverviewDto, SubmitTxRequest, SubmitTxResponse, TransactionDto, VestingDto,
};
use crate::error::{JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR, RpcError};
use crate::limits::{ClientKey, DEFAULT_MAX_TRACKED_CLIENTS, KeyedRateLimiter};
use crate::service::{DEFAULT_ACCOUNT_TX_LIMIT, MAX_PAGE_LIMIT, RpcService};
use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, Request, State};
use axum::http::header::{ACCESS_CONTROL_REQUEST_METHOD, CONTENT_TYPE, ORIGIN};
use axum::http::{HeaderMap, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use eleva_crypto::Network;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, broadcast};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tracing::{debug, info, warn};

/// Maximum HTTP request body size accepted by RPC endpoints (64 KiB DoS bound).
pub const MAX_RPC_BODY_BYTES: usize = 64 * 1024;

/// Default per-client budget for all HTTP requests (reads included) per minute.
pub const DEFAULT_MAX_READ_REQUESTS_PER_MIN: u32 = 1_200;

/// Default end-to-end timeout for a single HTTP request.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// Default number of storage-backed requests processed concurrently.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 64;

/// Default cap on simultaneously open WebSocket connections.
pub const DEFAULT_MAX_WS_CONNECTIONS: usize = 256;

/// Default cap on simultaneously open WebSocket connections per client.
pub const DEFAULT_MAX_WS_CONNECTIONS_PER_CLIENT: usize = 8;

/// Environment variable: comma-separated browser origins allowed to make write (POST) requests,
/// or `*` for any origin. Reads (GET) are allowed from any origin.
pub const ENV_CORS_ORIGINS: &str = "ELEVA_RPC_CORS_ORIGINS";

/// Environment variable: comma-separated IPs/CIDRs of reverse proxies whose
/// `X-Forwarded-For` header is trusted for client identification.
pub const ENV_TRUSTED_PROXIES: &str = "ELEVA_RPC_TRUSTED_PROXIES";

/// Environment variable: `true`/`false` to force the dev endpoints (`/api/v1/dev/seal`,
/// `eleva_sealBlock`) on or off. Unset means on only for a single-node Devnet.
pub const ENV_DEV_ENDPOINTS: &str = "ELEVA_RPC_DEV_ENDPOINTS";

/// Environment variable: per-client HTTP request budget per minute.
pub const ENV_MAX_READS_PER_MIN: &str = "ELEVA_RPC_MAX_REQUESTS_PER_MIN";

/// Environment variable: global WebSocket connection cap.
pub const ENV_MAX_WS_CONNECTIONS: &str = "ELEVA_RPC_MAX_WS_CONNECTIONS";

/// Default page size for block and recent-transaction REST queries.
const DEFAULT_LIST_LIMIT: usize = 20;

/// Default limit for pending transactions returned by mempool queries.
const DEFAULT_MEMPOOL_LIMIT: usize = 50;

/// How long a request waits for a free storage worker before failing with 503.
const WORKER_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(2);

/// Largest WebSocket frame/message accepted from clients (the stream is server-push only).
const WS_MAX_CLIENT_MESSAGE_BYTES: usize = 4 * 1024;

/// A WebSocket client that cannot accept a frame within this time is disconnected.
const WS_SEND_TIMEOUT: Duration = Duration::from_secs(10);

/// Browser origins allowed to make state-changing requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CorsOrigins {
    /// Any origin (the pre-audit behaviour; only sensible for a public faucet front-end).
    Any,
    /// Exact origins such as `https://explorer.example.org`, plus loopback origins
    /// (`localhost`, `127.0.0.0/8`, `[::1]`, any port), which are always allowed so a local
    /// explorer works without configuration. Empty means no other browser origin.
    List(Vec<String>),
}

impl CorsOrigins {
    fn allows(&self, origin: &HeaderValue) -> bool {
        let Ok(origin) = origin.to_str() else {
            return matches!(self, Self::Any);
        };
        let origin = origin.trim_end_matches('/');
        match self {
            Self::Any => true,
            Self::List(list) => {
                is_loopback_origin(origin)
                    || list
                        .iter()
                        .any(|allowed| allowed.eq_ignore_ascii_case(origin))
            }
        }
    }

    fn parse(raw: &str) -> Result<Self, RpcError> {
        let raw = raw.trim();
        if raw == "*" {
            return Ok(Self::Any);
        }
        let mut out = Vec::new();
        for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if item == "*" {
                return Ok(Self::Any);
            }
            if !(item.starts_with("http://") || item.starts_with("https://")) {
                return Err(RpcError::BadRequest(format!(
                    "{ENV_CORS_ORIGINS}: origin '{item}' must start with http:// or https://"
                )));
            }
            out.push(item.trim_end_matches('/').to_string());
        }
        Ok(Self::List(out))
    }
}

/// True for `http(s)://localhost`, `http(s)://127.x.y.z` or `http(s)://[::1]`, with an optional
/// port and nothing else. Only a page served from the user's own machine sends such an Origin:
/// a DNS-rebinding page still sends its own hostname, so this does not reopen that hole.
fn is_loopback_origin(origin: &str) -> bool {
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    let (host, after_host) = if let Some(v6) = rest.strip_prefix('[') {
        let Some(split) = v6.split_once(']') else {
            return false;
        };
        split
    } else {
        rest.find(':').map_or((rest, ""), |i| rest.split_at(i))
    };
    let port_ok = after_host.is_empty()
        || after_host.strip_prefix(':').is_some_and(|port| {
            !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit())
        });
    port_ok
        && (host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
}

/// An IP network in CIDR notation (a bare address is a /32 or /128).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    addr: IpAddr,
    prefix: u8,
}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, canonical_ip(ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = RpcError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let bad = || RpcError::BadRequest(format!("invalid IP/CIDR '{s}'"));
        let (addr_part, prefix_part) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr = canonical_ip(IpAddr::from_str(addr_part).map_err(|_| bad())?);
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_part {
            Some(p) => p.parse::<u8>().map_err(|_| bad())?,
            None => max,
        };
        if prefix > max {
            return Err(bad());
        }
        Ok(Self { addr, prefix })
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// HTTP-layer hardening settings for the RPC server.
#[derive(Debug, Clone)]
pub struct RpcServerConfig {
    /// Origins allowed to make browser write requests (default: none). Reads are open to all.
    pub cors_write_origins: CorsOrigins,
    /// Reverse proxies whose `X-Forwarded-For` is honoured (default: none).
    pub trusted_proxies: Vec<IpCidr>,
    /// Force dev endpoints on/off; `None` enables them only for a single-node Devnet.
    pub dev_endpoints: Option<bool>,
    /// Per-client budget for all HTTP requests per minute.
    pub max_requests_per_min: u32,
    /// End-to-end timeout for one HTTP request.
    pub request_timeout: Duration,
    /// Storage-backed requests processed concurrently (others wait briefly, then get 503).
    pub max_concurrent_requests: usize,
    /// Global WebSocket connection cap.
    pub max_ws_connections: usize,
    /// WebSocket connection cap per client.
    pub max_ws_connections_per_client: usize,
}

impl Default for RpcServerConfig {
    fn default() -> Self {
        Self {
            cors_write_origins: CorsOrigins::List(Vec::new()),
            trusted_proxies: Vec::new(),
            dev_endpoints: None,
            max_requests_per_min: DEFAULT_MAX_READ_REQUESTS_PER_MIN,
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_ws_connections: DEFAULT_MAX_WS_CONNECTIONS,
            max_ws_connections_per_client: DEFAULT_MAX_WS_CONNECTIONS_PER_CLIENT,
        }
    }
}

impl RpcServerConfig {
    /// Defaults overridden by the `ELEVA_RPC_*` environment variables.
    pub fn from_env() -> Result<Self, RpcError> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Defaults overridden by values from `lookup` (used by [`Self::from_env`] and tests).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, RpcError> {
        let mut cfg = Self::default();
        if let Some(raw) = lookup(ENV_CORS_ORIGINS) {
            cfg.cors_write_origins = CorsOrigins::parse(&raw)?;
        }
        if let Some(raw) = lookup(ENV_TRUSTED_PROXIES) {
            cfg.trusted_proxies = raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(IpCidr::from_str)
                .collect::<Result<_, _>>()?;
        }
        if let Some(raw) = lookup(ENV_DEV_ENDPOINTS) {
            cfg.dev_endpoints = Some(match raw.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => true,
                "0" | "false" | "no" | "off" => false,
                other => {
                    return Err(RpcError::BadRequest(format!(
                        "{ENV_DEV_ENDPOINTS}: expected true/false, got '{other}'"
                    )));
                }
            });
        }
        if let Some(raw) = lookup(ENV_MAX_READS_PER_MIN) {
            cfg.max_requests_per_min = raw.trim().parse().map_err(|_| {
                RpcError::BadRequest(format!("{ENV_MAX_READS_PER_MIN}: invalid number '{raw}'"))
            })?;
        }
        if let Some(raw) = lookup(ENV_MAX_WS_CONNECTIONS) {
            cfg.max_ws_connections = raw.trim().parse().map_err(|_| {
                RpcError::BadRequest(format!("{ENV_MAX_WS_CONNECTIONS}: invalid number '{raw}'"))
            })?;
        }
        Ok(cfg)
    }
}

/// Resolved identity of the caller, inserted into request extensions by the guard middleware.
#[derive(Debug, Clone, Copy)]
struct ClientIdentity {
    key: ClientKey,
}

struct Shared {
    origins: CorsOrigins,
    trusted_proxies: Vec<IpCidr>,
    dev_endpoints: bool,
    request_limiter: KeyedRateLimiter,
    request_timeout: Duration,
    workers: Arc<Semaphore>,
    ws_global: Arc<Semaphore>,
    ws_per_client: Mutex<HashMap<ClientKey, usize>>,
    max_ws_per_client: usize,
}

#[derive(Clone)]
struct AppState {
    service: RpcService,
    shared: Arc<Shared>,
}

/// Holds one WebSocket slot (global + per-client) for the lifetime of a connection.
struct WsSlot {
    _permit: OwnedSemaphorePermit,
    shared: Arc<Shared>,
    key: ClientKey,
}

impl Drop for WsSlot {
    fn drop(&mut self) {
        if let Ok(mut map) = self.shared.ws_per_client.lock()
            && let Some(count) = map.get_mut(&self.key)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.key);
            }
        }
    }
}

impl Shared {
    fn try_acquire_ws(self: &Arc<Self>, key: ClientKey) -> Result<WsSlot, RpcError> {
        let mut map = self
            .ws_per_client
            .lock()
            .map_err(|_| RpcError::Internal("websocket table lock poisoned".into()))?;
        let count = map.entry(key).or_insert(0);
        if *count >= self.max_ws_per_client {
            return Err(RpcError::RateLimited);
        }
        let permit = Arc::clone(&self.ws_global)
            .try_acquire_owned()
            .map_err(|_| RpcError::Busy("too many open WebSocket connections".into()))?;
        *count += 1;
        Ok(WsSlot {
            _permit: permit,
            shared: Arc::clone(self),
            key,
        })
    }
}

#[derive(Debug, Deserialize)]
struct BlocksQuery {
    limit: Option<usize>,
    from_height: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct LimitQuery {
    limit: Option<usize>,
    from_height: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct AccountQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

/// `limit`/`offset` page for the vault and staking listings.
#[derive(Debug, Deserialize)]
struct PageQuery {
    limit: Option<usize>,
    offset: Option<usize>,
}

/// Builds the Axum 0.8 router exposing Project Eleva's REST API, JSON-RPC 2.0 endpoint,
/// devnet/testnet faucet, and live WebSocket event stream, with default hardening settings.
pub fn build_router(service: RpcService) -> Router {
    build_router_with_config(service, &RpcServerConfig::default())
}

/// Builds the RPC router with explicit HTTP hardening settings.
pub fn build_router_with_config(service: RpcService, config: &RpcServerConfig) -> Router {
    let dev_endpoints = config
        .dev_endpoints
        .unwrap_or(service.is_single_node() && service.network() == Network::Devnet);
    let shared = Arc::new(Shared {
        origins: config.cors_write_origins.clone(),
        trusted_proxies: config.trusted_proxies.clone(),
        dev_endpoints,
        request_limiter: KeyedRateLimiter::new(
            config.max_requests_per_min,
            DEFAULT_MAX_TRACKED_CLIENTS,
        ),
        request_timeout: config.request_timeout,
        workers: Arc::new(Semaphore::new(config.max_concurrent_requests)),
        ws_global: Arc::new(Semaphore::new(config.max_ws_connections)),
        ws_per_client: Mutex::new(HashMap::new()),
        max_ws_per_client: config.max_ws_connections_per_client,
    });
    let state = AppState {
        service,
        shared: Arc::clone(&shared),
    };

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
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .layer(cors_layer(config.cors_write_origins.clone()))
        .with_state(state)
}

/// CORS policy: read-only requests (GET/HEAD) from any origin — the data is public and no
/// credentials are involved — while write requests are allowed only from configured origins.
fn cors_layer(origins: CorsOrigins) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, parts| {
            if origins.allows(origin) {
                return true;
            }
            let method = if parts.method == Method::OPTIONS {
                parts
                    .headers
                    .get(ACCESS_CONTROL_REQUEST_METHOD)
                    .and_then(|v| Method::from_bytes(v.as_bytes()).ok())
            } else {
                Some(parts.method.clone())
            };
            method.is_some_and(|m| m == Method::GET || m == Method::HEAD)
        }))
        .allow_methods([Method::GET, Method::HEAD, Method::POST, Method::OPTIONS])
        .allow_headers([CONTENT_TYPE])
        .max_age(Duration::from_secs(600))
}

/// Identifies the client, applies the per-client request budget, blocks cross-origin browser
/// writes from origins that are not allow-listed (CSRF / DNS-rebinding defence for nodes on
/// 127.0.0.1), and bounds the request's total time.
async fn guard(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let shared = &state.shared;
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let key = resolve_client_ip(peer, req.headers(), &shared.trusted_proxies)
        .map_or(ClientKey::UNKNOWN, ClientKey::from_ip);
    req.extensions_mut().insert(ClientIdentity { key });

    if !shared.request_limiter.check(key) {
        return RpcError::RateLimited.into_response();
    }

    let safe_method = req.method() == Method::GET
        || req.method() == Method::HEAD
        || req.method() == Method::OPTIONS;
    if !safe_method
        && let Some(origin) = req.headers().get(ORIGIN)
        && !shared.origins.allows(origin)
    {
        return RpcError::Forbidden(format!(
            "write requests from browser origin '{}' are not allowed; add it to {ENV_CORS_ORIGINS}",
            origin.to_str().unwrap_or("<invalid>")
        ))
        .into_response();
    }

    match tokio::time::timeout(shared.request_timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => RpcError::Busy("request timed out".into()).into_response(),
    }
}

/// Determines the client IP: the socket peer, unless that peer is a trusted proxy, in which case
/// `X-Forwarded-For` is walked from the right and the first hop that is not itself a trusted
/// proxy is used. Client-supplied hops to the left of that point are ignored.
fn resolve_client_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: &[IpCidr],
) -> Option<IpAddr> {
    let peer = canonical_ip(peer?);
    let is_trusted = |ip: IpAddr| trusted.iter().any(|net| net.contains(ip));
    if !is_trusted(peer) {
        return Some(peer);
    }
    let hops: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut candidate = peer;
    for hop in hops.iter().rev() {
        let Some(ip) = parse_forwarded_ip(hop) else {
            break;
        };
        candidate = ip;
        if !is_trusted(ip) {
            break;
        }
    }
    Some(candidate)
}

fn parse_forwarded_ip(hop: &str) -> Option<IpAddr> {
    if let Ok(ip) = IpAddr::from_str(hop) {
        return Some(canonical_ip(ip));
    }
    if let Ok(sock) = SocketAddr::from_str(hop) {
        return Some(canonical_ip(sock.ip()));
    }
    None
}

/// Binds a TCP listener at `addr` and serves the Eleva RPC/WS router until error or process exit.
/// HTTP hardening settings are read from the `ELEVA_RPC_*` environment variables.
pub async fn serve(addr: SocketAddr, service: RpcService) -> Result<(), RpcError> {
    serve_with_config(
        addr,
        service,
        RpcServerConfig::from_env()?,
        std::future::pending(),
    )
    .await
}

/// Binds a TCP listener at `addr` and serves the Eleva RPC/WS router until `shutdown` resolves.
/// HTTP hardening settings are read from the `ELEVA_RPC_*` environment variables.
pub async fn serve_with_shutdown<F>(
    addr: SocketAddr,
    service: RpcService,
    shutdown: F,
) -> Result<(), RpcError>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with_config(addr, service, RpcServerConfig::from_env()?, shutdown).await
}

/// Binds `addr` and serves the router with explicit settings until `shutdown` resolves.
pub async fn serve_with_config<F>(
    addr: SocketAddr,
    service: RpcService,
    config: RpcServerConfig,
    shutdown: F,
) -> Result<(), RpcError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    serve_listener(listener, service, config, shutdown).await
}

/// Serves the router on an already-bound listener, exposing each connection's peer address to
/// the per-client limits.
pub async fn serve_listener<F>(
    listener: TcpListener,
    service: RpcService,
    config: RpcServerConfig,
    shutdown: F,
) -> Result<(), RpcError>
where
    F: Future<Output = ()> + Send + 'static,
{
    let dev_default = service.is_single_node() && service.network() == Network::Devnet;
    info!(
        cors_write_origins = ?config.cors_write_origins,
        trusted_proxies = ?config.trusted_proxies,
        dev_endpoints = config.dev_endpoints.unwrap_or(dev_default),
        "RPC HTTP hardening settings"
    );
    let app = build_router_with_config(service, &config);
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown)
    .await?;
    Ok(())
}

/// Runs storage-backed work on the blocking pool, bounded by the worker semaphore. The permit
/// moves into the closure so it is held until the work really finishes, even if the request
/// future is cancelled by the timeout.
async fn run_blocking<T, F>(state: &AppState, f: F) -> Result<T, RpcError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, RpcError> + Send + 'static,
{
    let permit = tokio::time::timeout(
        WORKER_ACQUIRE_TIMEOUT,
        Arc::clone(&state.shared.workers).acquire_owned(),
    )
    .await
    .map_err(|_| RpcError::Busy("too many concurrent requests".into()))?
    .map_err(|_| RpcError::Internal("RPC worker pool closed".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| RpcError::Internal(format!("blocking RPC worker failed: {e}")))?
}

async fn get_health(State(state): State<AppState>) -> Result<Json<HealthDto>, RpcError> {
    let service = state.service.clone();
    let dto = run_blocking(&state, move || service.health()).await?;
    Ok(Json(dto))
}

async fn get_status(State(state): State<AppState>) -> Result<Json<NetworkStatusDto>, RpcError> {
    let service = state.service.clone();
    let dto = run_blocking(&state, move || service.status()).await?;
    Ok(Json(dto))
}

async fn get_blocks(
    State(state): State<AppState>,
    Query(query): Query<BlocksQuery>,
) -> Result<Json<Vec<BlockSummaryDto>>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    let from_height = query.from_height;
    let service = state.service.clone();
    let blocks = run_blocking(&state, move || service.latest_blocks(limit, from_height)).await?;
    Ok(Json(blocks))
}

async fn get_block_by_id(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<BlockDetailDto>, RpcError> {
    let service = state.service.clone();
    let detail = run_blocking(&state, move || service.block_by_id(&id)).await?;
    Ok(Json(detail))
}

async fn get_recent_txs(
    State(state): State<AppState>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<Vec<TransactionDto>>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    let from_height = query.from_height;
    let service = state.service.clone();
    let txs = run_blocking(&state, move || {
        service.recent_transactions_before(limit, from_height)
    })
    .await?;
    Ok(Json(txs))
}

async fn get_tx_by_id(
    State(state): State<AppState>,
    Path(txid): Path<String>,
) -> Result<Json<TransactionDto>, RpcError> {
    let service = state.service.clone();
    let tx = run_blocking(&state, move || service.transaction_by_id(&txid)).await?;
    Ok(Json(tx))
}

async fn get_account(
    State(state): State<AppState>,
    Path(address): Path<String>,
    Query(query): Query<AccountQuery>,
) -> Result<Json<AccountDto>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_ACCOUNT_TX_LIMIT);
    let offset = query.offset.unwrap_or(0);
    let service = state.service.clone();
    let acct = run_blocking(&state, move || {
        service.account_page(&address, limit, offset)
    })
    .await?;
    Ok(Json(acct))
}

async fn get_mempool(
    State(state): State<AppState>,
    Query(query): Query<LimitQuery>,
) -> Result<Json<MempoolDto>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_MEMPOOL_LIMIT);
    let service = state.service.clone();
    let view = run_blocking(&state, move || service.mempool_view(limit)).await?;
    Ok(Json(view))
}

async fn post_submit_tx(
    State(state): State<AppState>,
    Extension(ident): Extension<ClientIdentity>,
    Json(req): Json<SubmitTxRequest>,
) -> Result<Json<SubmitTxResponse>, RpcError> {
    let service = state.service.clone();
    let res = run_blocking(&state, move || {
        service.submit_raw_tx_hex_for(ident.key, &req.raw_tx_hex)
    })
    .await?;
    Ok(Json(res))
}

async fn post_faucet(
    State(state): State<AppState>,
    Extension(ident): Extension<ClientIdentity>,
    Json(req): Json<FaucetRequest>,
) -> Result<Json<FaucetResponse>, RpcError> {
    let service = state.service.clone();
    let res = run_blocking(&state, move || {
        service.request_faucet_for(ident.key, &req.address)
    })
    .await?;
    Ok(Json(res))
}

fn check_dev_endpoint(state: &AppState) -> Result<(), RpcError> {
    if state.service.network() == Network::MainnetReserved {
        return Err(RpcError::FaucetDisabled(
            "manual block sealing is disabled on MainnetReserved".into(),
        ));
    }
    if !state.shared.dev_endpoints {
        return Err(RpcError::Forbidden(format!(
            "dev endpoints are disabled on this node (set {ENV_DEV_ENDPOINTS}=true to enable)"
        )));
    }
    Ok(())
}

async fn post_dev_seal(
    State(state): State<AppState>,
) -> Result<Json<Option<BlockSummaryDto>>, RpcError> {
    check_dev_endpoint(&state)?;
    let service = state.service.clone();
    let res = run_blocking(&state, move || service.seal_pending_block()).await?;
    Ok(Json(res))
}

async fn get_vesting(
    State(state): State<AppState>,
    Path(address): Path<String>,
) -> Result<Json<VestingDto>, RpcError> {
    let service = state.service.clone();
    let dto = run_blocking(&state, move || service.vesting_by_address(&address)).await?;
    Ok(Json(dto))
}

async fn get_vaults(
    State(state): State<AppState>,
    Query(query): Query<PageQuery>,
) -> Result<Json<Vec<HybridVaultDto>>, RpcError> {
    let limit = query.limit.unwrap_or(DEFAULT_LIST_LIMIT);
    let offset = query.offset.unwrap_or(0);
    let service = state.service.clone();
    let dto = run_blocking(&state, move || service.list_vaults(limit, offset)).await?;
    Ok(Json(dto))
}

async fn get_vault_by_id(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<HybridVaultDto>, RpcError> {
    let service = state.service.clone();
    let dto = run_blocking(&state, move || service.vault_by_id(&id)).await?;
    Ok(Json(dto))
}

async fn get_staking(
    State(state): State<AppState>,
    Query(query): Query<PageQuery>,
) -> Result<Json<StakingOverviewDto>, RpcError> {
    let limit = query.limit.unwrap_or(MAX_PAGE_LIMIT);
    let offset = query.offset.unwrap_or(0);
    let service = state.service.clone();
    let dto = run_blocking(&state, move || service.staking_overview(limit, offset)).await?;
    Ok(Json(dto))
}

async fn post_jsonrpc(
    State(state): State<AppState>,
    Extension(ident): Extension<ClientIdentity>,
    body: Bytes,
) -> Json<JsonRpcResponse> {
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
            format!(
                "unsupported jsonrpc version '{}'; expected '2.0'",
                req.jsonrpc
            ),
        ));
    }

    let id = req.id.clone();
    let outcome = if req.method == "eleva_sealBlock" {
        match check_dev_endpoint(&state) {
            Ok(()) => {
                let service = state.service.clone();
                run_blocking(&state, move || to_json(service.seal_pending_block()?)).await
            }
            Err(err) => Err(err),
        }
    } else {
        let service = state.service.clone();
        run_blocking(&state, move || {
            dispatch_jsonrpc(&service, ident.key, &req.method, &req.params)
        })
        .await
    };
    match outcome {
        Ok(val) => Json(JsonRpcResponse::ok(id, val)),
        Err(err) => Json(JsonRpcResponse::err(
            id,
            err.jsonrpc_code(),
            err.to_string(),
        )),
    }
}

fn dispatch_jsonrpc(
    service: &RpcService,
    client: ClientKey,
    method: &str,
    params: &Value,
) -> Result<Value, RpcError> {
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
            let limit = extract_object_usize(params, "limit")?.unwrap_or(DEFAULT_ACCOUNT_TX_LIMIT);
            let offset = extract_object_usize(params, "offset")?.unwrap_or(0);
            to_json(service.account_page(&addr, limit, offset)?)
        }
        "eleva_getVesting" => {
            let addr = extract_string_param(params, &["address"])?;
            to_json(service.vesting_by_address(&addr)?)
        }
        "eleva_getVaults" => {
            let limit = extract_object_usize(params, "limit")?.unwrap_or(DEFAULT_LIST_LIMIT);
            let offset = extract_object_usize(params, "offset")?.unwrap_or(0);
            to_json(service.list_vaults(limit, offset)?)
        }
        "eleva_getVault" => {
            let id = extract_string_param(params, &["vault_id", "id"])?;
            to_json(service.vault_by_id(&id)?)
        }
        "eleva_getStaking" => {
            let limit = extract_object_usize(params, "limit")?.unwrap_or(MAX_PAGE_LIMIT);
            let offset = extract_object_usize(params, "offset")?.unwrap_or(0);
            to_json(service.staking_overview(limit, offset)?)
        }
        "eleva_getMempool" => {
            let limit =
                extract_optional_usize_param(params, "limit")?.unwrap_or(DEFAULT_MEMPOOL_LIMIT);
            to_json(service.mempool_view(limit)?)
        }
        "eleva_sendRawTransaction" => {
            let raw_hex = extract_string_param(params, &["raw_tx_hex", "raw_tx", "tx"])?;
            to_json(service.submit_raw_tx_hex_for(client, &raw_hex)?)
        }
        "eleva_requestFaucet" => {
            let addr = extract_string_param(params, &["address"])?;
            to_json(service.request_faucet_for(client, &addr)?)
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

/// Optional integer that is only accepted from named (object) params.
fn extract_object_usize(params: &Value, key: &str) -> Result<Option<usize>, RpcError> {
    match params {
        Value::Object(map) if map.contains_key(key) => extract_optional_usize_param(params, key),
        _ => Ok(None),
    }
}

async fn ws_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(ident): Extension<ClientIdentity>,
) -> Response {
    let slot = match state.shared.try_acquire_ws(ident.key) {
        Ok(slot) => slot,
        Err(err) => return err.into_response(),
    };
    let service = state.service.clone();
    ws.max_message_size(WS_MAX_CLIENT_MESSAGE_BYTES)
        .max_frame_size(WS_MAX_CLIENT_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _slot = slot;
            handle_ws_connection(socket, service).await;
        })
}

async fn send_ws(socket: &mut WebSocket, msg: Message) -> bool {
    matches!(
        tokio::time::timeout(WS_SEND_TIMEOUT, socket.send(msg)).await,
        Ok(Ok(()))
    )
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
                                if !send_ws(&mut socket, Message::Text(payload.into())).await {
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
                        if !send_ws(&mut socket, Message::Pong(payload)).await {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn loopback_origins_are_recognised_strictly() {
        for ok in [
            "http://localhost",
            "http://localhost:3000",
            "https://LOCALHOST:8443",
            "http://127.0.0.1:3000",
            "http://127.9.9.9",
            "http://[::1]:3000",
        ] {
            assert!(is_loopback_origin(ok), "{ok}");
        }
        for bad in [
            "http://localhost.evil.example",
            "http://localhost.evil.example:3000",
            "http://127.0.0.1.evil.example",
            "http://evil.example",
            "http://localhost:3000/path",
            "http://localhost:",
            "http://localhost:99999999",
            "http://[::ffff:8.8.8.8]",
            "http://[::1",
            "file://localhost",
            "null",
            "http://0.0.0.0:3000",
        ] {
            assert!(!is_loopback_origin(bad), "{bad}");
        }
    }

    #[test]
    fn xff_ignored_from_untrusted_peer() {
        let trusted = vec![IpCidr::from_str("10.0.0.1").unwrap()];
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        let ip = resolve_client_ip(Some(peer), &headers(&["1.2.3.4"]), &trusted);
        assert_eq!(ip, Some(peer));
    }

    #[test]
    fn xff_honoured_from_trusted_proxy_rightmost_untrusted_hop() {
        let trusted = vec![IpCidr::from_str("10.0.0.0/8").unwrap()];
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        // Client-forged left-most hop is ignored; the hop appended by the proxy wins.
        let ip = resolve_client_ip(
            Some(peer),
            &headers(&["6.6.6.6, 198.51.100.7", "10.0.0.2"]),
            &trusted,
        );
        assert_eq!(ip, Some("198.51.100.7".parse().unwrap()));
        // No header -> the proxy itself.
        assert_eq!(
            resolve_client_ip(Some(peer), &headers(&[]), &trusted),
            Some(peer)
        );
        // Garbage right-most hop -> stop at the proxy.
        assert_eq!(
            resolve_client_ip(Some(peer), &headers(&["not-an-ip"]), &trusted),
            Some(peer)
        );
    }

    #[test]
    fn cidr_matching_and_parsing() {
        let net = IpCidr::from_str("172.28.0.0/16").unwrap();
        assert!(net.contains("172.28.4.5".parse().unwrap()));
        assert!(!net.contains("172.29.0.1".parse().unwrap()));
        assert!(net.contains("::ffff:172.28.0.9".parse().unwrap()));
        let v6 = IpCidr::from_str("fd00::/8").unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!(IpCidr::from_str("10.0.0.0/33").is_err());
        assert!(IpCidr::from_str("nonsense").is_err());
        assert!(
            IpCidr::from_str("0.0.0.0/0")
                .unwrap()
                .contains("8.8.8.8".parse().unwrap())
        );
    }

    #[test]
    fn server_config_from_lookup() {
        let env: HashMap<&str, &str> = [
            (
                ENV_CORS_ORIGINS,
                "https://explorer.example.org/, http://localhost:3000",
            ),
            (ENV_TRUSTED_PROXIES, "172.28.0.2, 10.0.0.0/8"),
            (ENV_DEV_ENDPOINTS, "false"),
        ]
        .into_iter()
        .collect();
        let cfg = RpcServerConfig::from_lookup(|k| env.get(k).map(|v| v.to_string())).unwrap();
        assert_eq!(
            cfg.cors_write_origins,
            CorsOrigins::List(vec![
                "https://explorer.example.org".into(),
                "http://localhost:3000".into()
            ])
        );
        assert_eq!(cfg.trusted_proxies.len(), 2);
        assert_eq!(cfg.dev_endpoints, Some(false));

        let defaults = RpcServerConfig::from_lookup(|_| None).unwrap();
        assert_eq!(defaults.cors_write_origins, CorsOrigins::List(vec![]));
        assert!(defaults.trusted_proxies.is_empty());
        assert_eq!(defaults.dev_endpoints, None);

        assert!(
            RpcServerConfig::from_lookup(|k| (k == ENV_DEV_ENDPOINTS).then(|| "maybe".into()))
                .is_err()
        );
        assert!(
            RpcServerConfig::from_lookup(|k| (k == ENV_CORS_ORIGINS).then(|| "evil.com".into()))
                .is_err()
        );
        assert_eq!(
            RpcServerConfig::from_lookup(|k| (k == ENV_CORS_ORIGINS).then(|| "*".into()))
                .unwrap()
                .cors_write_origins,
            CorsOrigins::Any
        );
    }
}
