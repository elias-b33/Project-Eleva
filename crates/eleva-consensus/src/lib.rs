//! Project Eleva (`ELV`) — Consensus Engines (Single-Node Dev & Tendermint BFT).

pub mod bft;
pub mod error;
pub mod single_node;
pub mod types;
pub mod wal;

pub use bft::{
    BftStep, BftStepResult, BufferedMessageCounts, ConsensusMessage,
    DEFAULT_MAX_BLOCK_TIME_DRIFT_MS, EquivocationEvidence, FinalizedBlock, MAX_FUTURE_ROUNDS,
    MAX_PAST_ROUNDS_RETAINED, MAX_RETAINED_EQUIVOCATIONS, MAX_VALIDATORS, Proposal,
    QuorumCertificate, SIGNED_MSG_TAG_PROPOSAL, SIGNED_MSG_TAG_VOTE, TAG_EQUIVOCATION_EVIDENCE,
    TendermintEngine, ValidatorInfo, ValidatorSet,
    Vote, VoteType, load_finalized_block, load_stored_qc, validator_set_from_pos_state,
    verify_and_slash_equivocation,
};
pub use error::ConsensusError;
pub use single_node::SingleNodeEngine;
pub use types::{ConsensusMode, FinalityStatus, SealedBlock};
pub use wal::{
    ConsensusWal, MAX_WAL_RECORD_PAYLOAD, SignedVoteMap, WAL_HEADER_LEN, WAL_MAGIC, WAL_MAGIC_V1,
    WAL_RECORD_OVERHEAD, WalRecord,
};
