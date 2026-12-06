//! Project Eleva (`ELV`) — Persistent Single-Node Runtime (`elevad`).

pub mod error;
pub mod node;
pub mod gossip;
pub mod round_timer;
pub mod sync;
pub mod testnet;

pub use error::NodeError;
pub use node::{ElevaNode, GENESIS_FILENAME, LEDGER_DB_FILENAME, NodeConfig, NodeStatus, current_unix_ms};
