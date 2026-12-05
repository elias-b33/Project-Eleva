//! Asynchronous HTTP client for Project Eleva's live REST RPC endpoints.
//!
//! All network calls originate inside the Rust Tauri backend process so the
//! WebView never requires unrestricted outbound network permissions.

use eleva_crypto::Network;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Default local RPC endpoint matching `elevad devnet` and Docker testnet `eleva-node-0`.
pub const DEFAULT_RPC_URL: &str = "http://127.0.0.1:8545";

/// Structured error body returned by `eleva-rpc`.
#[derive(Debug, Clone, Deserialize)]
struct RpcErrorBody {
    #[allow(dead_code)]
    code: i32,
    message: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RpcErrorEnvelope {
    error: RpcErrorBody,
}

/// Live network status snapshot from `GET /api/v1/status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpcNetworkStatusDto {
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

/// Decoded transaction view returned by `eleva-rpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcTransactionDto {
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

/// Account balance, nonce, confirmed history, and live pending transactions from `GET /api/v1/address/{addr}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcAccountDto {
    pub address_bech32m: String,
    pub address_hex: String,
    pub balance_atomic: u64,
    pub balance_elv: String,
    pub nonce: u64,
    pub confirmed_tx_count: usize,
    pub confirmed_txs: Vec<RpcTransactionDto>,
    pub pending_txs: Vec<RpcTransactionDto>,
}

/// Request payload for `POST /api/v1/tx/submit`.
#[derive(Debug, Clone, Serialize)]
struct SubmitTxRequest {
    raw_tx_hex: String,
}

/// Response payload from `POST /api/v1/tx/submit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcSubmitTxResponse {
    pub tx_id: String,
    pub status: String,
    pub block_height: Option<u64>,
    pub encoded_bytes: usize,
}

/// Request payload for `POST /api/v1/faucet`.
#[derive(Debug, Clone, Serialize)]
struct FaucetRequest {
    address: String,
}

/// Response payload from `POST /api/v1/faucet`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcFaucetResponse {
    pub tx_id: String,
    pub recipient: String,
    pub amount_atomic: u64,
    pub amount_elv: String,
    pub block_height: Option<u64>,
}

/// Thin HTTP client for Eleva's REST RPC endpoints.
#[derive(Clone)]
pub struct ElevaRpcClient {
    http: Client,
}

impl ElevaRpcClient {
    pub fn new() -> Result<Self, String> {
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(12))
            .user_agent("eleva-desktop-wallet/0.1.0")
            .build()
            .map_err(|e| format!("failed to construct HTTP client: {e}"))?;
        Ok(Self { http })
    }

    pub async fn get_status(&self, rpc_url: &str) -> Result<RpcNetworkStatusDto, String> {
        let url = format!("{}/api/v1/status", rpc_url.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("node unreachable at {rpc_url}: {e}"))?;
        parse_json_response(resp).await
    }

    pub async fn get_account(
        &self,
        rpc_url: &str,
        address_bech32m: &str,
    ) -> Result<RpcAccountDto, String> {
        let url = format!(
            "{}/api/v1/address/{address_bech32m}",
            rpc_url.trim_end_matches('/')
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("node unreachable at {rpc_url}: {e}"))?;
        parse_json_response(resp).await
    }

    pub async fn submit_raw_tx(
        &self,
        rpc_url: &str,
        raw_tx_hex: String,
    ) -> Result<RpcSubmitTxResponse, String> {
        let url = format!("{}/api/v1/tx/submit", rpc_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .json(&SubmitTxRequest { raw_tx_hex })
            .send()
            .await
            .map_err(|e| format!("failed to broadcast transaction to {rpc_url}: {e}"))?;
        parse_json_response(resp).await
    }

    pub async fn request_faucet(
        &self,
        rpc_url: &str,
        address_bech32m: String,
    ) -> Result<RpcFaucetResponse, String> {
        let url = format!("{}/api/v1/faucet", rpc_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(&url)
            .json(&FaucetRequest {
                address: address_bech32m,
            })
            .send()
            .await
            .map_err(|e| format!("faucet request failed against {rpc_url}: {e}"))?;
        parse_json_response(resp).await
    }
}

async fn parse_json_response<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
) -> Result<T, String> {
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("failed to read node HTTP response: {e}"))?;

    if !status.is_success() {
        if let Ok(env) = serde_json::from_str::<RpcErrorEnvelope>(&body) {
            return Err(format!("RPC error ({}): {}", status.as_u16(), env.error.message));
        }
        let snippet = if body.len() > 200 {
            &body[..200]
        } else {
            &body
        };
        return Err(format!("RPC HTTP {} — {}", status.as_u16(), snippet.trim()));
    }

    serde_json::from_str::<T>(&body)
        .map_err(|e| format!("invalid JSON payload returned by node: {e}"))
}
