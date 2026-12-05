//! Project Eleva (`ELV`) — Consensus Abstraction & Single-Node Development Engine.

pub mod error;
pub mod single_node;
pub mod types;

pub use error::ConsensusError;
pub use single_node::SingleNodeEngine;
pub use types::{ConsensusMode, FinalityStatus, SealedBlock};
