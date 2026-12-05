use eleva_crypto::Network;
use eleva_mempool::MempoolStats;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Liveness and basic chain tip summary returned by `GET /health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthDto {
    pub status: String,
    pub network: Network,
    pub chain_id_hex: String,
    pub tip_height: u64,
    pub uptime_secs: u64,
}

/// Complete live network status snapshot returned by `GET /api/v1/status` and `eleva_getStatus`.
///
/// All values are computed strictly from persisted ledger state, active mempool entries,
/// and actual committed block timestamps (zero fabricated metrics).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkStatusDto {
    pub network: Network,
    pub chain_id: u64,
    pub chain_id_hex: String,
    pub consensus_mode: String,
    pub signature_algorithm: String,
    pub hash_algorithm: String,
    pub tip_height: u64,
    pub tip_hash: String,
    pub genesis_hash: String,
    pub state_root: String,
    pub circulating_supply_atomic: u64,
    pub circulating_supply_elv: String,
    pub max_supply_atomic: u64,
    pub max_supply_elv: String,
    pub total_burned_atomic: u64,
    pub min_tx_fee_atomic: u64,
    pub min_tx_fee_elv: String,
    pub mempool_tx_count: usize,
    pub mempool_bytes: usize,
    pub active_peers: usize,
    pub finality_status: String,
    pub avg_block_time_ms: Option<f64>,
    pub recent_tps: f64,
    pub uptime_secs: u64,
    pub faucet_enabled: bool,
}

/// Summary view of a committed block (without full transaction list).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockSummaryDto {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp_ms: u64,
    pub tx_merkle_root: String,
    pub state_root: String,
    pub proposer_bech32m: String,
    pub tx_count: u32,
    pub total_fees_atomic: u64,
    pub total_fees_elv: String,
    pub encoded_bytes: usize,
    pub finality_status: String,
    pub signature_algorithm: String,
}

/// Detailed view of a committed block including all decoded transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDetailDto {
    pub height: u64,
    pub hash: String,
    pub prev_hash: String,
    pub timestamp_ms: u64,
    pub tx_merkle_root: String,
    pub state_root: String,
    pub proposer_bech32m: String,
    pub tx_count: u32,
    pub total_fees_atomic: u64,
    pub total_fees_elv: String,
    pub encoded_bytes: usize,
    pub finality_status: String,
    pub signature_algorithm: String,
    pub transactions: Vec<TransactionDto>,
}

/// Decoded transaction view for both committed (`"confirmed"`) and mempool (`"pending"`) entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionDto {
    pub tx_id: String,
    pub status: String,
    pub block_height: Option<u64>,
    pub block_hash: Option<String>,
    pub chain_id: u64,
    pub sender_bech32m: String,
    pub recipient_bech32m: String,
    pub amount_atomic: u64,
    pub amount_elv: String,
    pub fee_atomic: u64,
    pub fee_elv: String,
    pub nonce: u64,
    pub memo_utf8_lossy: String,
    pub memo_hex: String,
    pub signature_algorithm: String,
    pub encoded_bytes: usize,
    pub finality_status: String,
}

/// Account state, confirmed history, and live pending transactions for a Bech32m address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDto {
    pub address_bech32m: String,
    pub address_hex: String,
    pub balance_atomic: u64,
    pub balance_elv: String,
    pub nonce: u64,
    pub confirmed_tx_count: usize,
    pub confirmed_txs: Vec<TransactionDto>,
    pub pending_txs: Vec<TransactionDto>,
}

/// Live mempool telemetry and fee-prioritized pending transaction list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MempoolDto {
    pub stats: MempoolStats,
    pub pending: Vec<TransactionDto>,
}

/// Request payload for `POST /api/v1/tx/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTxRequest {
    pub raw_tx_hex: String,
}

/// Response payload for `POST /api/v1/tx/submit` and `eleva_sendRawTransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTxResponse {
    pub tx_id: String,
    pub status: String,
    pub block_height: Option<u64>,
    pub encoded_bytes: usize,
}

/// Request payload for `POST /api/v1/faucet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaucetRequest {
    pub address: String,
}

/// Response payload for `POST /api/v1/faucet` and `eleva_requestFaucet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaucetResponse {
    pub tx_id: String,
    pub recipient: String,
    pub amount_atomic: u64,
    pub amount_elv: String,
    pub block_height: Option<u64>,
}

/// Standard JSON-RPC 2.0 request envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default)]
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

/// Standard JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcErrorObject {
    pub code: i32,
    pub message: String,
}

/// Standard JSON-RPC 2.0 response envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_value"
    )]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcErrorObject>,
}

fn deserialize_present_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

impl JsonRpcResponse {
    pub fn ok(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcErrorObject {
                code,
                message: message.into(),
            }),
        }
    }
}

/// Live chain event broadcast over WebSocket (`/ws`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum ChainEvent {
    PendingTx {
        tx_id: String,
        sender: String,
        recipient: String,
        amount_elv: String,
        fee_elv: String,
    },
    NewBlock {
        height: u64,
        hash: String,
        tx_count: u32,
        timestamp_ms: u64,
        finality_status: String,
    },
}
