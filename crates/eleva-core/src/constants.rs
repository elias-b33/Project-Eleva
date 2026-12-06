use crate::error::CoreError;
use eleva_crypto::SignatureAlgorithm;

/// Current Project Eleva protocol version.
pub const PROTOCOL_VERSION_V1: u8 = 1;

/// Human-readable asset name.
pub const ASSET_NAME: &str = "Eleva";

/// Ticker symbol.
pub const ASSET_SYMBOL: &str = "ELV";

/// Number of decimal places (8).
pub const DECIMALS: u8 = 8;

/// Atomic base units per 1 ELV (10^8).
pub const BASE_UNITS_PER_ELV: u64 = 100_000_000;

/// Hard maximum supply in whole ELV (100,000,000 ELV).
pub const MAX_SUPPLY_ELV: u64 = 100_000_000;

/// Hard maximum supply in atomic units (10^16).
pub const MAX_SUPPLY_ATOMIC: u64 = MAX_SUPPLY_ELV * BASE_UNITS_PER_ELV;

/// Default configurable minimum transaction fee (0.00010000 ELV = 10,000 atomic units).
pub const DEFAULT_MIN_TX_FEE: u64 = 10_000;

/// Maximum memo payload length in bytes.
pub const MAX_MEMO_BYTES: usize = 128;

/// Maximum serialized size in bytes of an ML-DSA-87-signed transaction (~7.4 KiB actual;
/// the 16 KiB bound prevents DoS). See [`max_tx_bytes_for`] for the per-algorithm limits.
pub const MAX_TX_BYTES: usize = 16_384;

/// Maximum serialized size in bytes of an SLH-DSA-256s-signed transaction. The FIPS 205
/// signature alone is 29,792 bytes, so a full transfer is ~29.3 KiB (+ memo); 32 KiB bound.
pub const MAX_SLH_DSA_TX_BYTES: usize = 32_768;

/// Largest per-algorithm transaction size limit (upper bound for any decodable transaction).
pub const MAX_ANY_TX_BYTES: usize = MAX_SLH_DSA_TX_BYTES;

/// Maximum serialized transaction size for a transaction signed with `alg`.
///
/// ML-DSA-87 transactions keep the tight [`MAX_TX_BYTES`] bound; SLH-DSA transactions get
/// [`MAX_SLH_DSA_TX_BYTES`] because their signatures alone exceed [`MAX_TX_BYTES`].
pub const fn max_tx_bytes_for(alg: SignatureAlgorithm) -> usize {
    match alg {
        SignatureAlgorithm::MlDsa87 => MAX_TX_BYTES,
        SignatureAlgorithm::SlhDsaSha2_256s | SignatureAlgorithm::SlhDsaShake256s => {
            MAX_SLH_DSA_TX_BYTES
        }
    }
}

/// Maximum serialized block size in bytes (2 MiB).
pub const MAX_BLOCK_BYTES: usize = 2_097_152;

/// Maximum transactions per block.
pub const MAX_BLOCK_TXS: usize = 256;

/// Formats an atomic unit balance as a human-readable string using pure integer arithmetic.
///
/// Example: `125_000_000` -> `"1.25000000 ELV"`.
pub fn format_elv(atomic: u64) -> String {
    let whole = atomic / BASE_UNITS_PER_ELV;
    let frac = atomic % BASE_UNITS_PER_ELV;
    format!("{whole}.{frac:08} {ASSET_SYMBOL}")
}

/// Parses a decimal ELV string (e.g. `"42.5"`, `"100"`, `"0.00010000"`) into atomic units
/// using pure integer arithmetic (never floating point).
pub fn parse_elv(input: &str) -> Result<u64, CoreError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.starts_with('+') {
        return Err(CoreError::InvalidAmountFormat(input.to_string()));
    }

    let mut parts = trimmed.split('.');
    let whole_str = parts
        .next()
        .ok_or_else(|| CoreError::InvalidAmountFormat(input.to_string()))?;
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(CoreError::InvalidAmountFormat(input.to_string()));
    }

    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CoreError::InvalidAmountFormat(input.to_string()));
    }
    let whole: u64 = whole_str
        .parse()
        .map_err(|_| CoreError::ArithmeticOverflow)?;
    let whole_atomic = whole
        .checked_mul(BASE_UNITS_PER_ELV)
        .ok_or(CoreError::ArithmeticOverflow)?;

    let frac_atomic: u64 = match frac_str {
        None => 0,
        Some(f) => {
            if f.is_empty() || f.len() > DECIMALS as usize || !f.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(CoreError::InvalidAmountFormat(input.to_string()));
            }
            let scale = 10u64.pow((DECIMALS as usize - f.len()) as u32);
            let parsed: u64 = f.parse().map_err(|_| CoreError::ArithmeticOverflow)?;
            parsed
                .checked_mul(scale)
                .ok_or(CoreError::ArithmeticOverflow)?
        }
    };

    let total = whole_atomic
        .checked_add(frac_atomic)
        .ok_or(CoreError::ArithmeticOverflow)?;
    if total > MAX_SUPPLY_ATOMIC {
        return Err(CoreError::SupplyCapExceeded {
            attempted: total as u128,
            max_supply: MAX_SUPPLY_ATOMIC,
        });
    }
    Ok(total)
}
