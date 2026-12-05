//! Project Eleva (`ELV`) — Tauri v2 Desktop Wallet Rust Backend.
//!
//! Private keys, the HKDF-SHA384 master seed, Argon2id + AES-256-GCM vault encryption and
//! FIPS 204 transaction signing stay inside this Rust process; no command returns private key
//! bytes or the seed to the WebView.
//!
//! The 24-word recovery phrase is the exception: it crosses the WebView boundary once when
//! `create_wallet` returns it for the user to write down, and again whenever the user types it
//! into the recovery form (`recover_wallet`). A compromised WebView at those moments sees it.
//!
//! Transfers are signed only from a backend-held preview (`preview_transfer` returns a
//! single-use `preview_id`; `sign_and_send_transfer` accepts nothing else), and exporting a
//! key backup requires the vault password again.

pub mod rpc;
pub mod vault;

use crate::rpc::{ElevaRpcClient, RpcFaucetResponse};
use crate::vault::{
    AccountStateResponse, AirGapSigningPreview, CreateWalletResponse, EncryptedBackupResponse, PublicAccountInfo,
    SubmitTransferResult, TransferConfirmationPreview, VAULT_FILENAME, VerifiedAirGapSummary,
    WalletManager, WalletStatus, parse_wallet_network,
};
use eleva_core::{
    SignedBroadcastPackage, UnsignedSigningPackage, WatchOnlyAccount, format_elv,
};
use std::sync::Arc;
use tauri::{Manager, State};
use zeroize::Zeroizing;

/// Shared Tauri managed backend state.
pub struct AppState {
    pub wallet: Arc<WalletManager>,
    pub rpc: ElevaRpcClient,
}

#[tauri::command]
fn wallet_status(state: State<'_, AppState>) -> Result<WalletStatus, String> {
    state.wallet.status().map_err(|e| e.to_string())
}

#[tauri::command]
async fn create_wallet(
    state: State<'_, AppState>,
    password: String,
    network: String,
    label: Option<String>,
) -> Result<CreateWalletResponse, String> {
    let net = parse_wallet_network(&network).map_err(|e| e.to_string())?;
    let wallet = Arc::clone(&state.wallet);
    let pw = Zeroizing::new(password);

    tokio::task::spawn_blocking(move || wallet.create_wallet(&pw, net, label))
        .await
        .map_err(|e| format!("wallet worker failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn recover_wallet(
    state: State<'_, AppState>,
    mnemonic: String,
    password: String,
    network: String,
    account_count: u32,
) -> Result<Vec<PublicAccountInfo>, String> {
    let net = parse_wallet_network(&network).map_err(|e| e.to_string())?;
    let wallet = Arc::clone(&state.wallet);
    let phrase = Zeroizing::new(mnemonic);
    let pw = Zeroizing::new(password);

    tokio::task::spawn_blocking(move || wallet.recover_wallet(&phrase, &pw, net, account_count))
        .await
        .map_err(|e| format!("wallet worker failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn unlock_wallet(
    state: State<'_, AppState>,
    password: String,
) -> Result<Vec<PublicAccountInfo>, String> {
    let wallet = Arc::clone(&state.wallet);
    let pw = Zeroizing::new(password);

    tokio::task::spawn_blocking(move || wallet.unlock_wallet(&pw))
        .await
        .map_err(|e| format!("wallet worker failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn lock_wallet(state: State<'_, AppState>) -> Result<WalletStatus, String> {
    state.wallet.lock_wallet().map_err(|e| e.to_string())
}

#[tauri::command]
fn set_auto_lock_timeout(state: State<'_, AppState>, secs: u64) -> Result<WalletStatus, String> {
    state
        .wallet
        .set_auto_lock_timeout(secs)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn touch_wallet_activity(state: State<'_, AppState>) -> Result<WalletStatus, String> {
    state.wallet.touch_activity().map_err(|e| e.to_string())
}

#[tauri::command]
async fn add_account(
    state: State<'_, AppState>,
    label: Option<String>,
) -> Result<Vec<PublicAccountInfo>, String> {
    let wallet = Arc::clone(&state.wallet);
    tokio::task::spawn_blocking(move || wallet.add_account(label))
        .await
        .map_err(|e| format!("wallet worker failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_network(
    state: State<'_, AppState>,
    network: String,
    rpc_url: String,
) -> Result<WalletStatus, String> {
    let net = parse_wallet_network(&network).map_err(|e| e.to_string())?;
    state
        .wallet
        .set_network(net, &rpc_url)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn export_encrypted_backup(
    state: State<'_, AppState>,
    account_index: u32,
    vault_password: String,
    backup_password: String,
) -> Result<EncryptedBackupResponse, String> {
    let wallet = Arc::clone(&state.wallet);
    let vault_pw = Zeroizing::new(vault_password);
    let pw = Zeroizing::new(backup_password);

    tokio::task::spawn_blocking(move || {
        wallet.export_encrypted_backup(account_index, &vault_pw, &pw)
    })
        .await
        .map_err(|e| format!("wallet worker failed: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn preview_transfer(
    state: State<'_, AppState>,
    account_index: u32,
    recipient_bech32m: String,
    amount_elv: String,
    fee_elv: String,
    memo: String,
) -> Result<TransferConfirmationPreview, String> {
    let (sender_bech32m, _network, rpc_url) = state
        .wallet
        .account_rpc_context(account_index)
        .map_err(|e| e.to_string())?;

    let status_dto = state.rpc.get_status(&rpc_url).await?;
    let account_dto = state.rpc.get_account(&rpc_url, &sender_bech32m).await?;

    state
        .wallet
        .build_transfer_preview(
            account_index,
            &recipient_bech32m,
            &amount_elv,
            &fee_elv,
            &memo,
            &account_dto,
            &status_dto,
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sign_and_send_transfer(
    state: State<'_, AppState>,
    preview_id: String,
) -> Result<SubmitTransferResult, String> {
    let wallet = Arc::clone(&state.wallet);
    let (tx, raw_hex, rpc_url, sender, recipient) =
        tokio::task::spawn_blocking(move || wallet.sign_previewed_transfer(&preview_id))
    .await
    .map_err(|e| format!("signing worker failed: {e}"))?
    .map_err(|e| e.to_string())?;

    let submitted = state.rpc.submit_raw_tx(&rpc_url, raw_hex).await?;

    Ok(SubmitTransferResult {
        tx_id: submitted.tx_id,
        status: submitted.status,
        block_height: submitted.block_height,
        encoded_bytes: submitted.encoded_bytes,
        sender,
        recipient,
        amount_elv: format_elv(tx.unsigned.amount),
        fee_elv: format_elv(tx.unsigned.fee),
        nonce: tx.unsigned.nonce,
    })
}

#[tauri::command]
async fn fetch_account_state(
    state: State<'_, AppState>,
    account_index: u32,
) -> Result<AccountStateResponse, String> {
    let (address_bech32m, expected_network, rpc_url) = state
        .wallet
        .account_rpc_context(account_index)
        .map_err(|e| e.to_string())?;

    let status_res = state.rpc.get_status(&rpc_url).await;
    let status = match status_res {
        Ok(s) => s,
        Err(err) => {
            return Ok(AccountStateResponse {
                node_online: false,
                network_mismatch: None,
                error: Some(err),
                account: None,
                status: None,
            });
        }
    };

    if status.network != expected_network || status.chain_id != expected_network.chain_id() {
        return Ok(AccountStateResponse {
            node_online: true,
            network_mismatch: Some(format!(
                "Wallet is on {:?} ({}1...) while RPC node at {} is serving {:?} ({})",
                expected_network,
                expected_network.hrp_str(),
                rpc_url,
                status.network,
                status.chain_id_hex
            )),
            error: None,
            account: None,
            status: Some(status),
        });
    }

    match state.rpc.get_account(&rpc_url, &address_bech32m).await {
        Ok(account) => Ok(AccountStateResponse {
            node_online: true,
            network_mismatch: None,
            error: None,
            account: Some(account),
            status: Some(status),
        }),
        Err(err) => Ok(AccountStateResponse {
            node_online: true,
            network_mismatch: None,
            error: Some(err),
            account: None,
            status: Some(status),
        }),
    }
}

#[tauri::command]
async fn request_faucet(
    state: State<'_, AppState>,
    account_index: u32,
) -> Result<RpcFaucetResponse, String> {
    let (address_bech32m, _network, rpc_url) = state
        .wallet
        .account_rpc_context(account_index)
        .map_err(|e| e.to_string())?;

    state
        .rpc
        .request_faucet(&rpc_url, address_bech32m)
        .await
}

#[tauri::command]
fn export_watch_only_account(
    state: State<'_, AppState>,
    account_index: u32,
) -> Result<WatchOnlyAccount, String> {
    state
        .wallet
        .export_watch_only_account(account_index)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn prepare_unsigned_airgap_tx(
    state: State<'_, AppState>,
    from_address: String,
    to_address: String,
    amount_elv: String,
    fee_elv: String,
    nonce: u64,
    memo: String,
) -> Result<UnsignedSigningPackage, String> {
    state
        .wallet
        .prepare_unsigned_airgap_tx(
            &from_address,
            &to_address,
            &amount_elv,
            &fee_elv,
            nonce,
            &memo,
        )
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn inspect_unsigned_airgap_package(
    state: State<'_, AppState>,
    package_json: String,
) -> Result<UnsignedSigningPackage, String> {
    state
        .wallet
        .inspect_unsigned_airgap_package(&package_json)
        .map_err(|e| e.to_string())
}

/// Verifies an unsigned air-gap package and stores it as a backend-held signing preview bound
/// to `account_index`; signing accepts only the returned `preview_id`.
#[tauri::command]
fn preview_airgap_signature(
    state: State<'_, AppState>,
    package_json: String,
    account_index: u32,
) -> Result<AirGapSigningPreview, String> {
    state
        .wallet
        .preview_airgap_signature(&package_json, account_index)
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn sign_airgap_package_offline(
    state: State<'_, AppState>,
    preview_id: String,
) -> Result<SignedBroadcastPackage, String> {
    let wallet = Arc::clone(&state.wallet);
    tokio::task::spawn_blocking(move || wallet.sign_airgap_package_offline(&preview_id))
    .await
    .map_err(|e| format!("offline signing worker failed: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn verify_signed_airgap_package(
    state: State<'_, AppState>,
    signed_json: String,
    unsigned_json_opt: Option<String>,
) -> Result<VerifiedAirGapSummary, String> {
    state
        .wallet
        .verify_signed_airgap_package(&signed_json, unsigned_json_opt.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn broadcast_signed_airgap_package(
    state: State<'_, AppState>,
    signed_json: String,
    unsigned_json_opt: Option<String>,
) -> Result<SubmitTransferResult, String> {
    let summary = state
        .wallet
        .verify_signed_airgap_package(&signed_json, unsigned_json_opt.as_deref())
        .map_err(|e| e.to_string())?;
    let (wallet_network, rpc_url) = state.wallet.rpc_context().map_err(|e| e.to_string())?;
    if summary.network != wallet_network {
        return Err(format!(
            "Signed package targets {:?} ({}1...) while wallet RPC is configured for {:?} ({}1...)",
            summary.network,
            summary.network.hrp_str(),
            wallet_network,
            wallet_network.hrp_str()
        ));
    }

    let submitted = state
        .rpc
        .submit_raw_tx(&rpc_url, summary.raw_tx_hex)
        .await?;

    Ok(SubmitTransferResult {
        tx_id: submitted.tx_id,
        status: submitted.status,
        block_height: submitted.block_height,
        encoded_bytes: submitted.encoded_bytes,
        sender: summary.sender,
        recipient: summary.recipient,
        amount_elv: summary.amount_elv,
        fee_elv: summary.fee_elv,
        nonce: summary.nonce,
    })
}

/// Launches the Tauri v2 desktop wallet runtime.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let rpc = ElevaRpcClient::new().expect("failed to initialize Eleva HTTP RPC client");

    tauri::Builder::default()
        .setup(move |app| {
            let vault_path = app
                .path()
                .app_data_dir()
                .map(|dir| dir.join(VAULT_FILENAME))
                .unwrap_or_else(|_| WalletManager::default_vault_path());

            let wallet = Arc::new(WalletManager::new(vault_path));
            app.manage(AppState { wallet, rpc });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            wallet_status,
            create_wallet,
            recover_wallet,
            unlock_wallet,
            lock_wallet,
            set_auto_lock_timeout,
            touch_wallet_activity,
            add_account,
            set_network,
            export_encrypted_backup,
            preview_transfer,
            sign_and_send_transfer,
            fetch_account_state,
            request_faucet,
            export_watch_only_account,
            prepare_unsigned_airgap_tx,
            inspect_unsigned_airgap_package,
            preview_airgap_signature,
            sign_airgap_package_offline,
            verify_signed_airgap_package,
            broadcast_signed_airgap_package,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Eleva Desktop Wallet");
}
