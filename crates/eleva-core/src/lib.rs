//! Project Eleva (`ELV`) — Core Protocol, Canonical Encoding & Deterministic State Machine.

pub mod block;
pub mod codec;
pub mod constants;
pub mod error;
pub mod execution;
pub mod genesis;
pub mod state;
pub mod transaction;

pub use block::{Block, BlockHeader, compute_tx_merkle_root};
pub use codec::{CanonicalCodec, Decoder, Encoder};
pub use constants::{
    ASSET_NAME, ASSET_SYMBOL, BASE_UNITS_PER_ELV, DECIMALS, DEFAULT_MIN_TX_FEE, MAX_BLOCK_BYTES,
    MAX_BLOCK_TXS, MAX_MEMO_BYTES, MAX_SUPPLY_ATOMIC, MAX_SUPPLY_ELV, MAX_TX_BYTES,
    PROTOCOL_VERSION_V1, format_elv, parse_elv,
};
pub use error::CoreError;
pub use execution::{ChainConfig, produce_block, validate_and_apply_block};
pub use genesis::{GenesisAllocation, GenesisConfig};
pub use state::{AccountState, WorldState};
pub use transaction::{Transaction, TxType, UnsignedTransaction};
