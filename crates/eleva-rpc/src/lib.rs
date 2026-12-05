//! Project Eleva (`ELV`) — Live REST, JSON-RPC 2.0, WebSocket & Devnet/Testnet Faucet RPC Server.

pub mod dto;
pub mod error;
pub mod router;
pub mod service;

pub use dto::{
    AccountDto, BlockDetailDto, BlockSummaryDto, ChainEvent, FaucetRequest, FaucetResponse,
    HealthDto, HybridVaultDto, JsonRpcErrorObject, JsonRpcRequest, JsonRpcResponse, MempoolDto,
    NetworkStatusDto, StakingOverviewDto, SubmitTxRequest, SubmitTxResponse, TransactionDto,
    ValidatorStakeDto, VestingDto,
};
pub use error::{
    ErrorBody, ErrorEnvelope, JSONRPC_FAUCET_DISABLED, JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST, JSONRPC_METHOD_NOT_FOUND, JSONRPC_NOT_FOUND,
    JSONRPC_PARSE_ERROR, JSONRPC_RATE_LIMITED, JSONRPC_SERVER_ERROR, RpcError,
};
pub use router::{MAX_RPC_BODY_BYTES, build_router, serve, serve_with_shutdown};
pub use service::{
    DEFAULT_MAX_WRITE_REQUESTS_PER_MIN, FaucetConfig, MAX_MEMPOOL_VIEW_LIMIT, MAX_PAGE_LIMIT,
    RpcConfig, RpcService,
};
