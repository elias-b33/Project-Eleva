/**
 * TypeScript DTOs strictly mirrored from `crates/eleva-rpc/src/dto.rs`,
 * `crates/eleva-rpc/src/error.rs`, `crates/eleva-mempool/src/pool.rs`,
 * and `crates/eleva-crypto/src/address.rs`.
 */

export type Network = "Devnet" | "Testnet" | "MainnetReserved";

export interface HealthDto {
  status: string;
  network: Network;
  chain_id_hex: string;
  tip_height: number;
  uptime_secs: number;
}

export interface NetworkStatusDto {
  network: Network;
  chain_id: number;
  chain_id_hex: string;
  consensus_mode: string;
  signature_algorithm: string;
  hash_algorithm: string;
  tip_height: number;
  tip_hash: string;
  genesis_hash: string;
  state_root: string;
  circulating_supply_atomic: number;
  circulating_supply_elv: string;
  max_supply_atomic: number;
  max_supply_elv: string;
  total_burned_atomic: number;
  min_tx_fee_atomic: number;
  min_tx_fee_elv: string;
  mempool_tx_count: number;
  mempool_bytes: number;
  active_peers: number;
  finality_status: string;
  avg_block_time_ms: number | null;
  recent_tps: number;
  uptime_secs: number;
  faucet_enabled: boolean;
}

export interface BlockSummaryDto {
  height: number;
  hash: string;
  prev_hash: string;
  timestamp_ms: number;
  tx_merkle_root: string;
  state_root: string;
  proposer_bech32m: string;
  tx_count: number;
  total_fees_atomic: number;
  total_fees_elv: string;
  encoded_bytes: number;
  finality_status: string;
  signature_algorithm: string;
}

export interface TransactionDto {
  tx_id: string;
  status: "confirmed" | "pending" | (string & {});
  block_height: number | null;
  block_hash: string | null;
  chain_id: number;
  sender_bech32m: string;
  recipient_bech32m: string;
  amount_atomic: number;
  amount_elv: string;
  fee_atomic: number;
  fee_elv: string;
  nonce: number;
  memo_utf8_lossy: string;
  memo_hex: string;
  signature_algorithm: string;
  encoded_bytes: number;
  finality_status: string;
}

export interface BlockDetailDto extends BlockSummaryDto {
  transactions: TransactionDto[];
}

export interface AccountDto {
  address_bech32m: string;
  address_hex: string;
  balance_atomic: number;
  balance_elv: string;
  nonce: number;
  confirmed_tx_count: number;
  confirmed_txs: TransactionDto[];
  pending_txs: TransactionDto[];
}

export interface MempoolStats {
  tx_count: number;
  total_bytes: number;
  unique_senders: number;
  min_fee: number | null;
  max_fee: number | null;
  median_fee: number | null;
  max_txs: number;
  max_bytes: number;
}

export interface MempoolDto {
  stats: MempoolStats;
  pending: TransactionDto[];
}

export interface SubmitTxRequest {
  raw_tx_hex: string;
}

export interface SubmitTxResponse {
  tx_id: string;
  status: string;
  block_height: number | null;
  encoded_bytes: number;
}

export interface FaucetRequest {
  address: string;
}

export interface FaucetResponse {
  tx_id: string;
  recipient: string;
  amount_atomic: number;
  amount_elv: string;
  block_height: number | null;
}

export interface ErrorBody {
  code: number;
  message: string;
}

export interface ErrorEnvelope {
  error: ErrorBody;
}

export interface PendingTxEvent {
  type: "PendingTx";
  tx_id: string;
  sender: string;
  recipient: string;
  amount_elv: string;
  fee_elv: string;
}

export interface NewBlockEvent {
  type: "NewBlock";
  height: number;
  hash: string;
  tx_count: number;
  timestamp_ms: number;
  finality_status: string;
}

export type ChainEvent = PendingTxEvent | NewBlockEvent;

export interface LiveEventItem {
  id: string;
  receivedAtMs: number;
  event: ChainEvent;
}

export interface RpcPreset {
  label: string;
  subtitle: string;
  url: string;
}
