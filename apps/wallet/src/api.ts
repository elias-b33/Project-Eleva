import { invoke } from "@tauri-apps/api/core";
import type {
  AccountStateResponse,
  CreateWalletResponse,
  EncryptedBackupResponse,
  PublicAccountInfo,
  RpcFaucetResponse,
  SubmitTransferResult,
  TransferConfirmationPreview,
  WalletNetwork,
  WalletStatus,
} from "./types";

/**
 * Checks whether the UI is running inside the native Tauri v2 desktop container.
 *
 * Security design: Project Eleva NEVER falls back to browser localStorage or
 * JavaScript key generation/signing. All cryptographic operations require the
 * Rust Tauri backend process.
 */
export function isTauriRuntime(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in (window as unknown as Record<string, unknown>)
  );
}

const TAURI_REQUIRED_MSG =
  "Desktop Rust runtime required: private keys and ML-DSA-87 signing are strictly isolated inside the Tauri v2 Rust backend and are disabled in standard web browsers. Launch via `npm run tauri dev`.";

async function invokeBackend<T>(
  command: string,
  args?: Record<string, unknown>
): Promise<T> {
  if (!isTauriRuntime()) {
    throw new Error(TAURI_REQUIRED_MSG);
  }
  try {
    return await invoke<T>(command, args);
  } catch (err) {
    if (typeof err === "string") {
      throw new Error(err);
    }
    if (err instanceof Error) {
      throw err;
    }
    throw new Error(String(err));
  }
}

export const walletApi = {
  walletStatus(): Promise<WalletStatus> {
    return invokeBackend<WalletStatus>("wallet_status");
  },

  createWallet(params: {
    password: string;
    network: WalletNetwork;
    label?: string;
  }): Promise<CreateWalletResponse> {
    return invokeBackend<CreateWalletResponse>("create_wallet", {
      password: params.password,
      network: params.network,
      label: params.label?.trim() ? params.label.trim() : null,
    });
  },

  recoverWallet(params: {
    mnemonic: string;
    password: string;
    network: WalletNetwork;
    accountCount: number;
  }): Promise<PublicAccountInfo[]> {
    return invokeBackend<PublicAccountInfo[]>("recover_wallet", {
      mnemonic: params.mnemonic,
      password: params.password,
      network: params.network,
      accountCount: params.accountCount,
    });
  },

  unlockWallet(password: string): Promise<PublicAccountInfo[]> {
    return invokeBackend<PublicAccountInfo[]>("unlock_wallet", { password });
  },

  lockWallet(): Promise<WalletStatus> {
    return invokeBackend<WalletStatus>("lock_wallet");
  },

  addAccount(label?: string): Promise<PublicAccountInfo[]> {
    return invokeBackend<PublicAccountInfo[]>("add_account", {
      label: label?.trim() ? label.trim() : null,
    });
  },

  setNetwork(network: WalletNetwork, rpcUrl: string): Promise<WalletStatus> {
    return invokeBackend<WalletStatus>("set_network", {
      network,
      rpcUrl,
    });
  },

  /** Requires the current vault password again, not just an unlocked session. */
  exportEncryptedBackup(
    accountIndex: number,
    vaultPassword: string,
    backupPassword: string
  ): Promise<EncryptedBackupResponse> {
    return invokeBackend<EncryptedBackupResponse>("export_encrypted_backup", {
      accountIndex,
      vaultPassword,
      backupPassword,
    });
  },

  previewTransfer(params: {
    accountIndex: number;
    recipientBech32m: string;
    amountElv: string;
    feeElv: string;
    memo: string;
  }): Promise<TransferConfirmationPreview> {
    return invokeBackend<TransferConfirmationPreview>("preview_transfer", {
      accountIndex: params.accountIndex,
      recipientBech32m: params.recipientBech32m,
      amountElv: params.amountElv,
      feeElv: params.feeElv,
      memo: params.memo,
    });
  },

  /**
   * Signs exactly the transfer the backend captured for `previewId` (single use, short expiry).
   * The WebView cannot change recipient, amount, fee, nonce or memo after the review step.
   */
  signAndSendTransfer(previewId: string): Promise<SubmitTransferResult> {
    return invokeBackend<SubmitTransferResult>("sign_and_send_transfer", {
      previewId,
    });
  },

  fetchAccountState(accountIndex: number): Promise<AccountStateResponse> {
    return invokeBackend<AccountStateResponse>("fetch_account_state", {
      accountIndex,
    });
  },

  requestFaucet(accountIndex: number): Promise<RpcFaucetResponse> {
    return invokeBackend<RpcFaucetResponse>("request_faucet", {
      accountIndex,
    });
  },
};

export function truncateMiddle(value: string, head = 12, tail = 10): string {
  if (value.length <= head + tail + 3) {
    return value;
  }
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}
