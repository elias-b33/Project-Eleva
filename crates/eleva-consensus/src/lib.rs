//! Project Eleva (`ELV`) — Consensus Engines (Single-Node Dev & Tendermint BFT).

pub mod bft;
pub mod error;
pub mod single_node;
pub mod types;

pub use bft::{
    BftStep, BftStepResult, ConsensusMessage, EquivocationEvidence, FinalizedBlock, MAX_VALIDATORS,
    Proposal, QuorumCertificate, TendermintEngine, ValidatorInfo, ValidatorSet, Vote, VoteType,
};
pub use error::ConsensusError;
pub use single_node::SingleNodeEngine;
pub use types::{ConsensusMode, FinalityStatus, SealedBlock};
