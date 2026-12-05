//! Project Eleva (`ELV`) — Live REST, JSON-RPC 2.0, WebSocket & Devnet/Testnet Faucet RPC Server.

pub mod dto;
pub mod error;
pub mod limits;
pub mod router;
pub mod service;

pub use dto::{
    AccountDto, BlockDetailDto, BlockSummaryDto, ChainEvent, FaucetRequest, FaucetResponse,
    HealthDto, HybridVaultDto, JsonRpcErrorObject, JsonRpcRequest, JsonRpcResponse, MempoolDto,
    NetworkStatusDto, StakingOverviewDto, SubmitTxRequest, SubmitTxResponse, TransactionDto,
    ValidatorStakeDto, VestingDto,
};
pub use error::{
    ErrorBody, ErrorEnvelope, JSONRPC_FAUCET_DISABLED, JSONRPC_FORBIDDEN, JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_NOT_FOUND,
    JSONRPC_PARSE_ERROR, JSONRPC_RATE_LIMITED, JSONRPC_SERVER_BUSY, JSONRPC_SERVER_ERROR, RpcError,
};
pub use limits::{ClientKey, KeyedRateLimiter};
pub use router::{
    CorsOrigins, ENV_CORS_ORIGINS, ENV_DEV_ENDPOINTS, ENV_MAX_READS_PER_MIN,
    ENV_MAX_WS_CONNECTIONS, ENV_TRUSTED_PROXIES, IpCidr, MAX_RPC_BODY_BYTES, RpcServerConfig,
    build_router, build_router_with_config, serve, serve_listener, serve_with_config,
    serve_with_shutdown,
};
pub use service::{
    DEFAULT_ACCOUNT_TX_LIMIT, DEFAULT_MAX_FAUCET_DRIPS_PER_DAY,
    DEFAULT_MAX_FAUCET_REQUESTS_PER_MIN, DEFAULT_MAX_WRITE_REQUESTS_PER_MIN, FaucetConfig,
    MAX_ACCOUNT_PENDING_TXS, MAX_MEMPOOL_VIEW_LIMIT, MAX_PAGE_LIMIT, MAX_RECENT_TX_BLOCK_SCAN,
    RpcConfig, RpcService,
};
