use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use eleva_consensus::ConsensusError;
use eleva_core::CoreError;
use eleva_crypto::CryptoError;
use eleva_mempool::MempoolError;
use eleva_storage::StorageError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Standard JSON-RPC 2.0 error codes plus Eleva server-defined error codes (`-32000..-32099`).
pub const JSONRPC_PARSE_ERROR: i32 = -32700;
pub const JSONRPC_INVALID_REQUEST: i32 = -32600;
pub const JSONRPC_METHOD_NOT_FOUND: i32 = -32601;
pub const JSONRPC_INVALID_PARAMS: i32 = -32602;
pub const JSONRPC_INTERNAL_ERROR: i32 = -32603;
pub const JSONRPC_SERVER_ERROR: i32 = -32000;
pub const JSONRPC_FAUCET_DISABLED: i32 = -32001;
pub const JSONRPC_RATE_LIMITED: i32 = -32002;
pub const JSONRPC_FORBIDDEN: i32 = -32003;
pub const JSONRPC_NOT_FOUND: i32 = -32004;
pub const JSONRPC_SERVER_BUSY: i32 = -32005;

/// Structured error payload returned by all REST error responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: i32,
    pub message: String,
}

/// Top-level JSON error wrapper: `{ "error": { "code": ..., "message": ... } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

/// Errors produced by Project Eleva RPC queries, mutations, faucet, and HTTP/WS transport.
#[derive(Debug, Error)]
pub enum RpcError {
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("method not found: {0}")]
    MethodNotFound(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("faucet disabled: {0}")]
    FaucetDisabled(String),

    #[error("faucet cooldown active for this address or client; retry after {retry_after_secs}s")]
    FaucetCooldown { retry_after_secs: u64 },

    #[error("faucet daily cap reached; retry after {retry_after_secs}s")]
    FaucetExhausted { retry_after_secs: u64 },

    #[error("rate limit exceeded for this client; slow down and retry shortly")]
    RateLimited,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("server busy: {0}")]
    Busy(String),

    #[error("mempool rejected transaction: {0}")]
    Mempool(Box<MempoolError>),

    #[error("protocol core error: {0}")]
    Core(Box<CoreError>),

    #[error("cryptographic error: {0}")]
    Crypto(#[from] CryptoError),

    #[error("consensus engine error: {0}")]
    Consensus(Box<ConsensusError>),

    #[error("ledger storage error: {0}")]
    Storage(Box<StorageError>),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("internal RPC error: {0}")]
    Internal(String),
}

impl From<MempoolError> for RpcError {
    fn from(err: MempoolError) -> Self {
        Self::Mempool(Box::new(err))
    }
}

impl From<CoreError> for RpcError {
    fn from(err: CoreError) -> Self {
        Self::Core(Box::new(err))
    }
}

impl From<ConsensusError> for RpcError {
    fn from(err: ConsensusError) -> Self {
        Self::Consensus(Box::new(err))
    }
}

impl From<StorageError> for RpcError {
    fn from(err: StorageError) -> Self {
        Self::Storage(Box::new(err))
    }
}

impl RpcError {
    /// Maps this error to its canonical HTTP status code.
    pub const fn http_status(&self) -> StatusCode {
        match self {
            Self::InvalidRequest(_)
            | Self::BadRequest(_)
            | Self::Mempool(_)
            | Self::Core(_)
            | Self::Crypto(_) => StatusCode::BAD_REQUEST,
            Self::MethodNotFound(_) | Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::FaucetDisabled(_) | Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::FaucetCooldown { .. } | Self::FaucetExhausted { .. } | Self::RateLimited => {
                StatusCode::TOO_MANY_REQUESTS
            }
            Self::Busy(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Consensus(_) | Self::Storage(_) | Self::Io(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }

    /// Maps this error to its JSON-RPC 2.0 numeric error code.
    pub const fn jsonrpc_code(&self) -> i32 {
        match self {
            Self::InvalidRequest(_) => JSONRPC_INVALID_REQUEST,
            Self::MethodNotFound(_) => JSONRPC_METHOD_NOT_FOUND,
            Self::BadRequest(_) => JSONRPC_INVALID_PARAMS,
            Self::NotFound(_) => JSONRPC_NOT_FOUND,
            Self::FaucetDisabled(_) => JSONRPC_FAUCET_DISABLED,
            Self::Forbidden(_) => JSONRPC_FORBIDDEN,
            Self::Busy(_) => JSONRPC_SERVER_BUSY,
            Self::FaucetCooldown { .. } | Self::FaucetExhausted { .. } | Self::RateLimited => {
                JSONRPC_RATE_LIMITED
            }
            Self::Mempool(_) | Self::Core(_) | Self::Crypto(_) => JSONRPC_SERVER_ERROR,
            Self::Consensus(_) | Self::Storage(_) | Self::Io(_) | Self::Internal(_) => {
                JSONRPC_INTERNAL_ERROR
            }
        }
    }
}

impl IntoResponse for RpcError {
    fn into_response(self) -> Response {
        let status = self.http_status();
        let code = self.jsonrpc_code();
        let retry_after = match &self {
            Self::FaucetCooldown { retry_after_secs }
            | Self::FaucetExhausted { retry_after_secs } => Some(*retry_after_secs),
            Self::RateLimited => Some(60),
            Self::Busy(_) => Some(1),
            _ => None,
        };
        let body = ErrorEnvelope {
            error: ErrorBody {
                code,
                message: self.to_string(),
            },
        };
        let mut resp = (status, Json(body)).into_response();
        if let Some(secs) = retry_after
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}
