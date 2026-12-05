export type WalletNetwork = "Devnet" | "Testnet";

export interface PublicAccountInfo {
  index: number;
  label: string;
  address_bech32m: string;
  address_hex: string;
  pubkey_fingerprint: string;
  pubkey_bytes: number;
  sig_alg: string;
  sig_alg_id: number;
  derivation_path: string;
}

export interface WalletStatus {
  initialized: boolean;
  unlocked: boolean;
  network: WalletNetwork;
  chain_id_hex: string;
  rpc_url: string;
  account_count: number;
  accounts: PublicAccountInfo[];
  vault_path: string;
  auto_lock_secs: number;
  idle_remaining_secs: number | null;
}

export interface CreateWalletResponse {
  mnemonic_once: string;
  warning: string;
  network: WalletNetwork;
  chain_id_hex: string;
  rpc_url: string;
  accounts: PublicAccountInfo[];
}

export interface EncryptedBackupResponse {
  filename: string;
  keystore_json: string;
  address_bech32m: string;
  kdf: string;
  cipher: string;
}

export interface TransferConfirmationPreview {
  /** Backend handle for the exact reviewed transfer; single use, expires after ~2 minutes. */
  preview_id: string;
  account_index: number;
  sender: string;
  recipient: string;
  amount_elv: string;
  amount_atomic: number;
  fee_elv: string;
  fee_atomic: number;
  total_debit_elv: string;
  total_debit_atomic: number;
  available_balance_elv: string;
  available_balance_atomic: number;
  nonce: number;
  chain_id: number;
  chain_id_hex: string;
  network: WalletNetwork;
  memo: string;
  memo_bytes: number;
  sig_alg: string;
  estimated_tx_bytes: number;
  min_tx_fee_elv: string;
}

export interface SubmitTransferResult {
  tx_id: string;
  status: string;
  block_height: number | null;
  encoded_bytes: number;
  sender: string;
  recipient: string;
  amount_elv: string;
  fee_elv: string;
  nonce: number;
}

export interface RpcNetworkStatusDto {
  network: WalletNetwork | "MainnetReserved";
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

export interface RpcTransactionDto {
  tx_id: string;
  status: string;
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

export interface RpcAccountDto {
  address_bech32m: string;
  address_hex: string;
  balance_atomic: number;
  balance_elv: string;
  nonce: number;
  confirmed_tx_count: number;
  confirmed_txs: RpcTransactionDto[];
  pending_txs: RpcTransactionDto[];
}

export interface AccountStateResponse {
  node_online: boolean;
  network_mismatch: string | null;
  error: string | null;
  account: RpcAccountDto | null;
  status: RpcNetworkStatusDto | null;
}

export interface RpcFaucetResponse {
  tx_id: string;
  recipient: string;
  amount_atomic: number;
  amount_elv: string;
  block_height: number | null;
}

export interface WatchOnlyAccount {
  format: string;
  network: WalletNetwork | "MainnetReserved";
  address_bech32m: string;
  algorithm: string;
  public_key_hex: string;
  label: string;
  checksum_sha384: string;
}

export interface UnsignedSigningPackage {
  format: string;
  network: WalletNetwork | "MainnetReserved";
  chain_id: number;
  sender_bech32m: string;
  recipient_bech32m: string;
  amount_atomic: number;
  amount_elv: string;
  fee_atomic: number;
  fee_elv: string;
  nonce: number;
  memo_utf8_lossy: string;
  algorithm: string;
  unsigned_ecbe_hex: string;
  signing_digest_sha384: string;
  sas_fingerprint: string;
  envelope_checksum_sha384: string;
}

/** Backend-held review of an unsigned package; signing accepts only `preview_id`. */
export interface AirGapSigningPreview {
  preview_id: string;
  account_index: number;
  package: UnsignedSigningPackage;
}

export interface SignedBroadcastPackage {
  format: string;
  network: WalletNetwork | "MainnetReserved";
  chain_id: number;
  tx_id: string;
  source_signing_digest_sha384: string;
  sas_fingerprint: string;
  signed_ecbe_hex: string;
  envelope_checksum_sha384: string;
}

export interface VerifiedAirGapSummary {
  tx_id: string;
  network: WalletNetwork | "MainnetReserved";
  chain_id: number;
  sender: string;
  recipient: string;
  amount_elv: string;
  amount_atomic: number;
  fee_elv: string;
  fee_atomic: number;
  nonce: number;
  memo: string;
  algorithm: string;
  sas_fingerprint: string;
  encoded_bytes: number;
  cross_checked_unsigned: boolean;
  raw_tx_hex: string;
}

export type ActiveTab = "overview" | "send" | "receive" | "airgap" | "security";
