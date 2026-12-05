//! Project Eleva (`ELV`) — Persistent Single-Node Runtime (`elevad`).

pub mod error;
pub mod node;
pub mod sync;

pub use error::NodeError;
pub use node::{ElevaNode, GENESIS_FILENAME, LEDGER_DB_FILENAME, NodeConfig, NodeStatus, current_unix_ms};
