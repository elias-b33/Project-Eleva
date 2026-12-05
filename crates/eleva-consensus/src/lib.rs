//! Project Eleva (`ELV`) — Consensus Engines (Single-Node Dev & Tendermint BFT).

pub mod bft;
pub mod error;
pub mod single_node;
pub mod types;
pub mod wal;

pub use bft::{
    BftStep, BftStepResult, ConsensusMessage, EquivocationEvidence, FinalizedBlock, MAX_VALIDATORS,
    Proposal, QuorumCertificate, TAG_EQUIVOCATION_EVIDENCE, TendermintEngine, ValidatorInfo,
    ValidatorSet, Vote, VoteType, validator_set_from_pos_state, verify_and_slash_equivocation,
};
pub use error::ConsensusError;
pub use single_node::SingleNodeEngine;
pub use types::{ConsensusMode, FinalityStatus, SealedBlock};
pub use wal::{ConsensusWal, SignedVoteMap, WAL_MAGIC, WAL_PAYLOAD_LEN, WAL_RECORD_LEN};
