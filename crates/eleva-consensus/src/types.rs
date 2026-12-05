use eleva_core::Block;
use eleva_crypto::Hash384;

/// Active consensus execution mode for an Eleva node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConsensusMode {
    /// Local single-node development engine (immediate single-proposer finality).
    SingleNodeDev,
    /// Multi-validator Byzantine Fault Tolerant Tendermint consensus (quorum >= 2f + 1).
    TendermintBft,
}

/// Finality proof status attached to a committed Eleva block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinalityStatus {
    /// Committed directly by a single-node development proposer.
    SingleNodeCommitted { height: u64, block_hash: Hash384 },
    /// Finalized by a BFT supermajority quorum of validator ML-DSA-87 commit signatures.
    BftFinalized {
        height: u64,
        round: u32,
        block_hash: Hash384,
        quorum_signatures: usize,
    },
}

impl FinalityStatus {
    pub const fn height(&self) -> u64 {
        match self {
            Self::SingleNodeCommitted { height, .. } | Self::BftFinalized { height, .. } => *height,
        }
    }

    pub const fn block_hash(&self) -> Hash384 {
        match self {
            Self::SingleNodeCommitted { block_hash, .. }
            | Self::BftFinalized { block_hash, .. } => *block_hash,
        }
    }

    pub const fn mode(&self) -> ConsensusMode {
        match self {
            Self::SingleNodeCommitted { .. } => ConsensusMode::SingleNodeDev,
            Self::BftFinalized { .. } => ConsensusMode::TendermintBft,
        }
    }
}

/// Newly sealed, verified, and atomically persisted block with its finality status and tx IDs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBlock {
    pub block: Block,
    pub finality: FinalityStatus,
    pub tx_ids: Vec<Hash384>,
}
