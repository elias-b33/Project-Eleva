//! Tendermint BFT Consensus Engine with Post-Quantum ML-DSA-87 Quorum Certificates.
//!
//! Implements the formally analyzed Tendermint BFT state machine
//! (Buchman, Kwon, Milosevic — *The latest gossip on BFT consensus*, arXiv:1807.04938):
//! - Deterministic round-robin proposer selection.
//! - Three-phase rounds (`Propose` -> `Prevote` -> `Precommit`) with locking/valid-value rules.
//! - Safety under `< 1/3` Byzantine voting power; liveness under partial synchrony after GST.
//! - Every proposal, vote, and Quorum Certificate is authenticated with **ML-DSA-87 (FIPS 204)**
//!   under domain-separated context `ELEVA-VOTE-v1:<chain_id_le>`.
//! - Conflicting double-votes by the same validator produce verifiable [`EquivocationEvidence`].

use crate::error::ConsensusError;
use crate::types::{ConsensusMode, FinalityStatus, SealedBlock};
use crate::wal::ConsensusWal;
use eleva_core::{
    Block, CanonicalCodec, ChainConfig, CoreError, Decoder, Encoder, GenesisConfig,
    PROTOCOL_VERSION_V1, Transaction, WorldState, produce_block, validate_and_apply_block,
};
use eleva_crypto::{
    ADDRESS_RAW_LEN, Address, Hash384, KeyPair, ML_DSA_87_SIG_LEN, PublicKey, Signature,
    SignatureAlgorithm, TAG_VOTE, tagged_hash, tagged_hash_parts, vote_signing_context,
};
use eleva_storage::LedgerStore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Hard cap on validator count in wire decoding (anti-DoS bound).
pub const MAX_VALIDATORS: usize = 128;

/// Domain separation tag for canonical equivocation evidence digests.
pub const TAG_EQUIVOCATION_EVIDENCE: &str = "EQUIVOCATION_EVIDENCE";

/// Single validator entry in a BFT validator set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorInfo {
    pub address: Address,
    pub pubkey: PublicKey,
    pub voting_power: u64,
}

#[allow(clippy::result_large_err)]
impl ValidatorInfo {
    pub fn new(pubkey: PublicKey, voting_power: u64) -> Result<Self, ConsensusError> {
        if voting_power == 0 {
            return Err(ConsensusError::InvalidValidatorSet(
                "validator voting power must be > 0".into(),
            ));
        }
        let address = Address::from_public_key(&pubkey);
        Ok(Self {
            address,
            pubkey,
            voting_power,
        })
    }
}

/// Canonically ordered BFT validator set with `> 2/3` supermajority quorum calculation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: Vec<ValidatorInfo>,
    by_address: HashMap<Address, usize>,
    total_voting_power: u64,
}

#[allow(clippy::result_large_err)]
impl ValidatorSet {
    pub fn new(mut validators: Vec<ValidatorInfo>) -> Result<Self, ConsensusError> {
        if validators.is_empty() {
            return Err(ConsensusError::InvalidValidatorSet(
                "validator set cannot be empty".into(),
            ));
        }
        if validators.len() > MAX_VALIDATORS {
            return Err(ConsensusError::InvalidValidatorSet(format!(
                "validator count {} exceeds MAX_VALIDATORS ({MAX_VALIDATORS})",
                validators.len()
            )));
        }

        // Canonical ascending ordering by raw 34-byte Address ensures all nodes agree on indices.
        validators.sort_by_key(|v| v.address);

        let mut by_address = HashMap::with_capacity(validators.len());
        let mut total_voting_power: u64 = 0;

        for (idx, v) in validators.iter().enumerate() {
            if v.voting_power == 0 {
                return Err(ConsensusError::InvalidValidatorSet(
                    "validator voting power must be > 0".into(),
                ));
            }
            if Address::from_public_key(&v.pubkey) != v.address {
                return Err(ConsensusError::InvalidValidatorSet(
                    "validator address does not match public key".into(),
                ));
            }
            if by_address.insert(v.address, idx).is_some() {
                return Err(ConsensusError::InvalidValidatorSet(format!(
                    "duplicate validator address {}",
                    v.address
                )));
            }
            total_voting_power = total_voting_power
                .checked_add(v.voting_power)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }

        Ok(Self {
            validators,
            by_address,
            total_voting_power,
        })
    }

    pub fn validators(&self) -> &[ValidatorInfo] {
        &self.validators
    }

    pub fn len(&self) -> usize {
        self.validators.len()
    }

    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    pub const fn total_voting_power(&self) -> u64 {
        self.total_voting_power
    }

    /// Strict BFT supermajority threshold: `floor(2 * total / 3) + 1`.
    /// For `n = 4` equal validators (`total = 4`), quorum = `3` (tolerates `f = 1`).
    pub const fn quorum_threshold(&self) -> u64 {
        ((self.total_voting_power as u128 * 2) / 3 + 1) as u64
    }

    pub fn get(&self, addr: &Address) -> Option<&ValidatorInfo> {
        self.by_address.get(addr).map(|&idx| &self.validators[idx])
    }

    pub fn contains(&self, addr: &Address) -> bool {
        self.by_address.contains_key(addr)
    }

    /// Deterministic round-robin proposer for `(height, round)`.
    pub fn proposer_for(&self, height: u64, round: u32) -> &ValidatorInfo {
        let idx = ((height as u128 + round as u128) % self.validators.len() as u128) as usize;
        &self.validators[idx]
    }
}

/// Tendermint BFT consensus vote phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum VoteType {
    Prevote = 0x01,
    Precommit = 0x02,
}

impl VoteType {
    pub const fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Result<Self, CoreError> {
        match v {
            0x01 => Ok(Self::Prevote),
            0x02 => Ok(Self::Precommit),
            other => Err(CoreError::Encoding(format!(
                "invalid BFT vote_type discriminant 0x{other:02x}"
            ))),
        }
    }
}

/// ML-DSA-87 signed Tendermint BFT vote (`Prevote` or `Precommit`, for a block hash or `nil`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vote {
    pub chain_id: u64,
    pub height: u64,
    pub round: u32,
    pub vote_type: VoteType,
    pub block_hash: Option<Hash384>,
    pub validator: Address,
    pub sig_alg: SignatureAlgorithm,
    pub signature: Vec<u8>,
}

#[allow(clippy::result_large_err)]
impl Vote {
    /// Canonical ECBE unsigned vote signing bytes.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut enc = Encoder::with_capacity(112);
        enc.write_u8(PROTOCOL_VERSION_V1);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.height);
        enc.write_u32(self.round);
        enc.write_u8(self.vote_type.to_u8());
        match self.block_hash {
            Some(h) => {
                enc.write_u8(1);
                enc.write_fixed(h.as_bytes());
            }
            None => {
                enc.write_u8(0);
            }
        }
        enc.write_fixed(self.validator.as_bytes());
        enc.write_u8(self.sig_alg.to_u8());
        enc.into_bytes()
    }

    /// Creates and signs a BFT vote with `keypair` under `ELEVA-VOTE-v1:<chain_id_le>`.
    pub fn sign_new(
        chain_id: u64,
        height: u64,
        round: u32,
        vote_type: VoteType,
        block_hash: Option<Hash384>,
        keypair: &KeyPair,
    ) -> Result<Self, ConsensusError> {
        let validator = Address::from_public_key(keypair.public_key());
        let mut vote = Self {
            chain_id,
            height,
            round,
            vote_type,
            block_hash,
            validator,
            sig_alg: keypair.algorithm(),
            signature: Vec::new(),
        };
        let payload = vote.signing_bytes();
        let ctx = vote_signing_context(chain_id);
        let sig = keypair.sign(&payload, &ctx)?;
        vote.signature = sig.as_bytes().to_vec();
        Ok(vote)
    }

    /// Verifies validator membership, `chain_id`, and ML-DSA-87 signature.
    pub fn verify<'a>(
        &self,
        validators: &'a ValidatorSet,
        expected_chain_id: u64,
    ) -> Result<&'a ValidatorInfo, ConsensusError> {
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            }
            .into());
        }
        let info = validators
            .get(&self.validator)
            .ok_or(ConsensusError::UnknownValidator(self.validator))?;
        if info.pubkey.algorithm() != self.sig_alg {
            return Err(ConsensusError::InvalidBftMessage(
                "vote signature algorithm mismatch with registered validator key".into(),
            ));
        }
        let sig = Signature::from_bytes(self.sig_alg, self.signature.clone())?;
        let payload = self.signing_bytes();
        let ctx = vote_signing_context(self.chain_id);
        info.pubkey.verify(&payload, &sig, &ctx)?;
        Ok(info)
    }

    pub fn hash(&self) -> Result<Hash384, CoreError> {
        let encoded = self.encode_canonical()?;
        Ok(tagged_hash(TAG_VOTE, &encoded))
    }
}

impl CanonicalCodec for Vote {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        let unsigned = self.signing_bytes();
        enc.write_fixed(&unsigned);
        enc.write_bytes(&self.signature)?;
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("vote.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("vote.chain_id")?;
        let height = dec.read_u64("vote.height")?;
        let round = dec.read_u32("vote.round")?;
        let vote_type = VoteType::from_u8(dec.read_u8("vote.vote_type")?)?;
        let block_hash = match dec.read_u8("vote.has_hash")? {
            0 => None,
            1 => Some(Hash384(dec.read_fixed::<48>("vote.block_hash")?)),
            other => {
                return Err(CoreError::Encoding(format!(
                    "invalid vote.has_hash flag {other}"
                )));
            }
        };
        let validator = Address::from_raw_bytes(dec.read_fixed::<ADDRESS_RAW_LEN>("vote.validator")?, false)?;
        let sig_alg = SignatureAlgorithm::from_u8(dec.read_u8("vote.sig_alg")?)?;
        let max_sig = sig_alg.expected_signature_len().unwrap_or(ML_DSA_87_SIG_LEN);
        let signature = dec.read_bytes("vote.signature", max_sig)?;
        Ok(Self {
            chain_id,
            height,
            round,
            vote_type,
            block_hash,
            validator,
            sig_alg,
            signature,
        })
    }
}

/// Cryptographic BFT finality proof consisting of `> 2/3` distinct ML-DSA-87 `Precommit` votes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumCertificate {
    pub chain_id: u64,
    pub height: u64,
    pub round: u32,
    pub block_hash: Hash384,
    pub precommits: Vec<Vote>,
}

#[allow(clippy::result_large_err)]
impl QuorumCertificate {
    /// Verifies that every precommit is cryptographically valid for `(chain_id, height, round, block_hash)`,
    /// comes from a distinct registered validator, and totals `>= validators.quorum_threshold()`.
    pub fn verify(
        &self,
        validators: &ValidatorSet,
        expected_chain_id: u64,
    ) -> Result<u64, ConsensusError> {
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            }
            .into());
        }
        if self.precommits.len() > MAX_VALIDATORS {
            return Err(ConsensusError::InvalidBftMessage(
                "quorum certificate exceeds MAX_VALIDATORS".into(),
            ));
        }

        let mut seen = BTreeSet::new();
        let mut power: u64 = 0;

        for vote in &self.precommits {
            if vote.vote_type != VoteType::Precommit {
                return Err(ConsensusError::InvalidBftMessage(
                    "QC contains non-Precommit vote".into(),
                ));
            }
            if vote.height != self.height
                || vote.round != self.round
                || vote.block_hash != Some(self.block_hash)
            {
                return Err(ConsensusError::InvalidBftMessage(
                    "QC vote height/round/hash mismatch".into(),
                ));
            }
            if !seen.insert(vote.validator) {
                return Err(ConsensusError::InvalidBftMessage(
                    "QC contains duplicate validator signature".into(),
                ));
            }
            let info = vote.verify(validators, expected_chain_id)?;
            power = power
                .checked_add(info.voting_power)
                .ok_or(CoreError::ArithmeticOverflow)?;
        }

        let required = validators.quorum_threshold();
        if power < required {
            return Err(ConsensusError::InsufficientQuorum {
                actual: power,
                required,
            });
        }
        Ok(power)
    }
}

impl CanonicalCodec for QuorumCertificate {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        if self.precommits.len() > MAX_VALIDATORS {
            return Err(CoreError::SizeLimitExceeded {
                field: "qc.precommits",
                actual: self.precommits.len(),
                max: MAX_VALIDATORS,
            });
        }
        enc.write_u8(PROTOCOL_VERSION_V1);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.height);
        enc.write_u32(self.round);
        enc.write_fixed(self.block_hash.as_bytes());
        enc.write_u32(self.precommits.len() as u32);
        for v in &self.precommits {
            v.encode_to(enc)?;
        }
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("qc.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("qc.chain_id")?;
        let height = dec.read_u64("qc.height")?;
        let round = dec.read_u32("qc.round")?;
        let block_hash = Hash384(dec.read_fixed::<48>("qc.block_hash")?);
        let count = dec.read_u32("qc.precommit_count")? as usize;
        if count > MAX_VALIDATORS {
            return Err(CoreError::SizeLimitExceeded {
                field: "qc.precommits",
                actual: count,
                max: MAX_VALIDATORS,
            });
        }
        let mut precommits = Vec::with_capacity(count);
        for _ in 0..count {
            precommits.push(Vote::decode_from(dec)?);
        }
        Ok(Self {
            chain_id,
            height,
            round,
            block_hash,
            precommits,
        })
    }
}

/// Self-contained cryptographic proof of Byzantine double-voting (equivocation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EquivocationEvidence {
    pub vote_a: Vote,
    pub vote_b: Vote,
}

#[allow(clippy::result_large_err)]
impl EquivocationEvidence {
    /// Verifies both votes are valid ML-DSA-87 signatures by the SAME validator at the SAME
    /// `(chain_id, height, round, vote_type)` for DIFFERENT `block_hash` values.
    pub fn verify(
        &self,
        validators: &ValidatorSet,
        expected_chain_id: u64,
    ) -> Result<Address, ConsensusError> {
        if self.vote_a.validator != self.vote_b.validator
            || self.vote_a.height != self.vote_b.height
            || self.vote_a.round != self.vote_b.round
            || self.vote_a.vote_type != self.vote_b.vote_type
        {
            return Err(ConsensusError::InvalidEquivocationEvidence(
                "votes do not share validator/height/round/vote_type".into(),
            ));
        }
        if self.vote_a.block_hash == self.vote_b.block_hash {
            return Err(ConsensusError::InvalidEquivocationEvidence(
                "votes target the exact same block_hash (not conflicting)".into(),
            ));
        }
        self.vote_a.verify(validators, expected_chain_id)?;
        self.vote_b.verify(validators, expected_chain_id)?;
        Ok(self.vote_a.validator)
    }

    /// Computes a deterministic, order-independent SHA-384 digest over the two conflicting votes.
    ///
    /// Orders `vote_a` and `vote_b` canonically by their vote hashes so swapping
    /// `(vote_a, vote_b)` -> `(vote_b, vote_a)` produces the exact same digest.
    pub fn canonical_hash(&self) -> Result<Hash384, CoreError> {
        let hash_a = self.vote_a.hash()?;
        let hash_b = self.vote_b.hash()?;
        let (first, second) = if hash_a <= hash_b {
            (hash_a, hash_b)
        } else {
            (hash_b, hash_a)
        };
        Ok(tagged_hash_parts(
            TAG_EQUIVOCATION_EVIDENCE,
            &[first.as_bytes(), second.as_bytes()],
        ))
    }
}

/// Derives the active Tendermint BFT [`ValidatorSet`] directly from on-chain Proof-of-Stake
/// [`WorldState`] (non-jailed validators meeting `min_validator_stake` with whole-ELV voting power).
#[allow(clippy::result_large_err)]
pub fn validator_set_from_pos_state(state: &WorldState) -> Result<ValidatorSet, ConsensusError> {
    let active = state.active_pos_validators();
    let mut infos = Vec::with_capacity(active.len());
    for (expected_addr, pubkey_bytes, voting_power) in active {
        let pk = PublicKey::from_bytes(SignatureAlgorithm::MlDsa87, pubkey_bytes)?;
        let info = ValidatorInfo::new(pk, voting_power)?;
        if info.address != expected_addr {
            return Err(ConsensusError::InvalidValidatorSet(format!(
                "PoS validator address mismatch: state has {expected_addr}, pubkey derives {}",
                info.address
            )));
        }
        infos.push(info);
    }
    ValidatorSet::new(infos)
}

/// Cryptographically verifies Byzantine [`EquivocationEvidence`] against `validators` and `chain_id`,
/// derives an order-independent canonical `evidence_hash`, and executes automated on-chain PoS
/// slashing and permanent jailing via [`WorldState::slash_validator_equivocation`].
#[allow(clippy::result_large_err)]
pub fn verify_and_slash_equivocation(
    state: &mut WorldState,
    evidence: &EquivocationEvidence,
    validators: &ValidatorSet,
    chain_id: u64,
) -> Result<(Address, u64), ConsensusError> {
    let culprit = evidence.verify(validators, chain_id)?;
    let evidence_hash = evidence.canonical_hash()?;
    let slashed_amount = state.slash_validator_equivocation(culprit, evidence_hash)?;
    Ok((culprit, slashed_amount))
}

/// Tendermint BFT block proposal signed by the designated round proposer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub chain_id: u64,
    pub height: u64,
    pub round: u32,
    pub valid_round: Option<u32>,
    pub block: Block,
    pub proposer: Address,
    pub sig_alg: SignatureAlgorithm,
    pub signature: Vec<u8>,
}

#[allow(clippy::result_large_err)]
impl Proposal {
    pub fn signing_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let block_hash = self.block.hash()?;
        let mut enc = Encoder::with_capacity(128);
        enc.write_u8(PROTOCOL_VERSION_V1);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.height);
        enc.write_u32(self.round);
        match self.valid_round {
            Some(vr) => {
                enc.write_u8(1);
                enc.write_u32(vr);
            }
            None => enc.write_u8(0),
        }
        enc.write_fixed(block_hash.as_bytes());
        enc.write_fixed(self.proposer.as_bytes());
        enc.write_u8(self.sig_alg.to_u8());
        Ok(enc.into_bytes())
    }

    pub fn sign_new(
        chain_id: u64,
        round: u32,
        valid_round: Option<u32>,
        block: Block,
        proposer_kp: &KeyPair,
    ) -> Result<Self, ConsensusError> {
        let proposer = Address::from_public_key(proposer_kp.public_key());
        let height = block.header.height;
        let mut prop = Self {
            chain_id,
            height,
            round,
            valid_round,
            block,
            proposer,
            sig_alg: proposer_kp.algorithm(),
            signature: Vec::new(),
        };
        let payload = prop.signing_bytes()?;
        let ctx = vote_signing_context(chain_id);
        let sig = proposer_kp.sign(&payload, &ctx)?;
        prop.signature = sig.as_bytes().to_vec();
        Ok(prop)
    }

    pub fn verify(
        &self,
        validators: &ValidatorSet,
        expected_chain_id: u64,
    ) -> Result<Hash384, ConsensusError> {
        if self.chain_id != expected_chain_id {
            return Err(CoreError::ChainIdMismatch {
                expected: expected_chain_id,
                actual: self.chain_id,
            }
            .into());
        }
        if self.block.header.height != self.height {
            return Err(CoreError::InvalidBlockHeight {
                expected: self.height,
                actual: self.block.header.height,
            }
            .into());
        }
        let expected_proposer = validators.proposer_for(self.height, self.round);
        if self.proposer != expected_proposer.address {
            return Err(ConsensusError::UnexpectedProposer {
                height: self.height,
                round: self.round,
                expected: expected_proposer.address,
                actual: self.proposer,
            });
        }
        if self.valid_round.is_some_and(|vr| vr >= self.round) {
            return Err(ConsensusError::InvalidBftMessage(
                "proposal valid_round must be < round".into(),
            ));
        }
        if expected_proposer.pubkey.algorithm() != self.sig_alg {
            return Err(ConsensusError::InvalidBftMessage(
                "proposal signature algorithm mismatch with registered validator key".into(),
            ));
        }
        if !validators.contains(&self.block.header.proposer) {
            return Err(ConsensusError::UnknownValidator(self.block.header.proposer));
        }
        if self.valid_round.is_none() && self.block.header.proposer != self.proposer {
            return Err(ConsensusError::InvalidBftMessage(
                "fresh proposal block header proposer does not match proposal proposer".into(),
            ));
        }
        self.block.header.verify_proposer_signature()?;
        let sig = Signature::from_bytes(self.sig_alg, self.signature.clone())?;
        let payload = self.signing_bytes()?;
        let ctx = vote_signing_context(self.chain_id);
        expected_proposer.pubkey.verify(&payload, &sig, &ctx)?;
        Ok(self.block.hash()?)
    }
}

impl CanonicalCodec for Proposal {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(PROTOCOL_VERSION_V1);
        enc.write_u64(self.chain_id);
        enc.write_u64(self.height);
        enc.write_u32(self.round);
        match self.valid_round {
            Some(vr) => {
                enc.write_u8(1);
                enc.write_u32(vr);
            }
            None => enc.write_u8(0),
        }
        self.block.encode_to(enc)?;
        enc.write_fixed(self.proposer.as_bytes());
        enc.write_u8(self.sig_alg.to_u8());
        enc.write_bytes(&self.signature)?;
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("proposal.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        let chain_id = dec.read_u64("proposal.chain_id")?;
        let height = dec.read_u64("proposal.height")?;
        let round = dec.read_u32("proposal.round")?;
        let valid_round = match dec.read_u8("proposal.has_valid_round")? {
            0 => None,
            1 => Some(dec.read_u32("proposal.valid_round")?),
            other => {
                return Err(CoreError::Encoding(format!(
                    "invalid proposal.has_valid_round {other}"
                )));
            }
        };
        let block = Block::decode_from(dec)?;
        let proposer = Address::from_raw_bytes(
            dec.read_fixed::<ADDRESS_RAW_LEN>("proposal.proposer")?,
            false,
        )?;
        let sig_alg = SignatureAlgorithm::from_u8(dec.read_u8("proposal.sig_alg")?)?;
        let max_sig = sig_alg.expected_signature_len().unwrap_or(ML_DSA_87_SIG_LEN);
        let signature = dec.read_bytes("proposal.signature", max_sig)?;
        Ok(Self {
            chain_id,
            height,
            round,
            valid_round,
            block,
            proposer,
            sig_alg,
            signature,
        })
    }
}

/// A committed Eleva block paired with its verifiable ML-DSA-87 Quorum Certificate (for P2P sync).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalizedBlock {
    pub block: Block,
    pub qc: QuorumCertificate,
}

impl CanonicalCodec for FinalizedBlock {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        self.block.encode_to(enc)?;
        self.qc.encode_to(enc)?;
        Ok(())
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let block = Block::decode_from(dec)?;
        let qc = QuorumCertificate::decode_from(dec)?;
        Ok(Self { block, qc })
    }
}

/// Wire message exchanged over P2P Gossipsub `/eleva/v1/consensus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConsensusMessage {
    Proposal(Box<Proposal>),
    Vote(Vote),
    FinalizedBlock(Box<FinalizedBlock>),
}

impl CanonicalCodec for ConsensusMessage {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        match self {
            Self::Proposal(p) => {
                enc.write_u8(0x01);
                p.encode_to(enc)
            }
            Self::Vote(v) => {
                enc.write_u8(0x02);
                v.encode_to(enc)
            }
            Self::FinalizedBlock(fb) => {
                enc.write_u8(0x03);
                fb.encode_to(enc)
            }
        }
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        match dec.read_u8("consensus_msg.tag")? {
            0x01 => Ok(Self::Proposal(Box::new(Proposal::decode_from(dec)?))),
            0x02 => Ok(Self::Vote(Vote::decode_from(dec)?)),
            0x03 => Ok(Self::FinalizedBlock(Box::new(FinalizedBlock::decode_from(dec)?))),
            other => Err(CoreError::Encoding(format!(
                "unknown consensus message tag 0x{other:02x}"
            ))),
        }
    }
}

/// Tendermint BFT round step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BftStep {
    Propose,
    Prevote,
    Precommit,
}

/// Result returned from processing a single [`ConsensusMessage`] in [`TendermintEngine`].
#[derive(Debug, Default)]
pub struct BftStepResult {
    pub outbound: Vec<ConsensusMessage>,
    pub finalized: Option<(SealedBlock, QuorumCertificate)>,
    pub equivocation: Option<EquivocationEvidence>,
}

/// Event-driven Tendermint BFT Consensus Engine backed by an ACID [`LedgerStore`].
///
/// Enforces:
/// - Anti-self-equivocation tracking (`own_signed_votes`).
/// - Strict Tendermint locking & valid-value polka rules (arXiv:1807.04938).
/// - Independent `validate_and_apply_block` before voting or committing.
/// - ML-DSA-87 Quorum Certificate verification and cryptographic equivocation capture.
pub struct TendermintEngine<S: LedgerStore> {
    store: S,
    validators: ValidatorSet,
    local_keypair: KeyPair,
    local_address: Address,
    config: ChainConfig,

    // Active height state
    height: u64,
    round: u32,
    step: BftStep,
    locked_value: Option<Hash384>,
    locked_round: Option<u32>,
    valid_value: Option<(Hash384, Block)>,
    valid_round: Option<u32>,

    // Per-round consensus message pools for current height
    proposals: HashMap<u32, Proposal>,
    blocks_by_hash: HashMap<Hash384, (Block, WorldState)>,
    prevotes: HashMap<u32, BTreeMap<Address, Vote>>,
    precommits: HashMap<u32, BTreeMap<Address, Vote>>,

    // Persisted QCs for finalized heights (cached in RAM + durable in `LedgerStore::BLOCK_QCS`)
    qcs_by_height: HashMap<u64, QuorumCertificate>,
    epoch_length: Option<u64>,

    // Anti-self-equivocation guard, optional crash-safe WAL & captured Byzantine evidence
    own_signed_votes: HashMap<(u64, u32, VoteType), Option<Hash384>>,
    wal: Option<ConsensusWal>,
    equivocations: Vec<EquivocationEvidence>,
}

#[allow(clippy::result_large_err)]
impl<S: LedgerStore> TendermintEngine<S> {
    /// Initializes an empty store from `genesis_config` or cold-loads an existing store
    /// after full integrity verification, starting BFT consensus at `tip_height + 1`.
    pub fn initialize_or_load(
        store: S,
        genesis_config: &GenesisConfig,
        validators: ValidatorSet,
        local_keypair: KeyPair,
    ) -> Result<Self, ConsensusError> {
        Self::initialize_or_load_internal(store, genesis_config, validators, local_keypair, None)
    }

    /// Initializes or cold-loads the Tendermint BFT engine with a persistent crash-safe
    /// [`ConsensusWal`] at `wal_path`, restoring all previously signed votes into the
    /// anti-self-equivocation guard before any new round can execute.
    pub fn initialize_or_load_with_wal(
        store: S,
        genesis_config: &GenesisConfig,
        validators: ValidatorSet,
        local_keypair: KeyPair,
        wal_path: impl AsRef<Path>,
    ) -> Result<Self, ConsensusError> {
        Self::initialize_or_load_internal(
            store,
            genesis_config,
            validators,
            local_keypair,
            Some(wal_path.as_ref()),
        )
    }

    fn initialize_or_load_internal(
        store: S,
        genesis_config: &GenesisConfig,
        validators: ValidatorSet,
        local_keypair: KeyPair,
        wal_path: Option<&Path>,
    ) -> Result<Self, ConsensusError> {
        let local_address = Address::from_public_key(local_keypair.public_key());
        if !validators.contains(&local_address) {
            return Err(ConsensusError::UnknownValidator(local_address));
        }

        let (wal, own_signed_votes) = match wal_path {
            Some(path) => {
                let (opened_wal, persisted_votes) = ConsensusWal::open_or_create(path)?;
                (Some(opened_wal), persisted_votes)
            }
            None => (None, HashMap::new()),
        };

        let (genesis_block, genesis_state) = genesis_config.build_genesis()?;
        let expected_genesis_hash = genesis_block.hash()?;

        let meta = if !store.is_initialized()? {
            store.commit_genesis(&genesis_block, &genesis_state, genesis_config.min_tx_fee)?;
            store.verify_integrity(Some(expected_genesis_hash))?
        } else {
            store.verify_integrity(Some(expected_genesis_hash))?
        };

        if meta.chain_id != genesis_config.chain_id {
            return Err(ConsensusError::ChainConfigMismatch {
                field: "chain_id",
                expected: genesis_config.chain_id,
                actual: meta.chain_id,
            });
        }
        if meta.min_tx_fee != genesis_config.min_tx_fee {
            return Err(ConsensusError::ChainConfigMismatch {
                field: "min_tx_fee",
                expected: genesis_config.min_tx_fee,
                actual: meta.min_tx_fee,
            });
        }

        let next_height = meta
            .tip_height
            .checked_add(1)
            .ok_or(CoreError::ArithmeticOverflow)?;

        Ok(Self {
            store,
            validators,
            local_keypair,
            local_address,
            config: ChainConfig {
                chain_id: genesis_config.chain_id,
                min_tx_fee: genesis_config.min_tx_fee,
            },
            height: next_height,
            round: 0,
            step: BftStep::Propose,
            locked_value: None,
            locked_round: None,
            valid_value: None,
            valid_round: None,
            proposals: HashMap::new(),
            blocks_by_hash: HashMap::new(),
            prevotes: HashMap::new(),
            precommits: HashMap::new(),
            qcs_by_height: HashMap::new(),
            epoch_length: None,
            own_signed_votes,
            wal,
            equivocations: Vec::new(),
        })
    }

    pub const fn mode(&self) -> ConsensusMode {
        ConsensusMode::TendermintBft
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn round(&self) -> u32 {
        self.round
    }

    pub const fn step(&self) -> BftStep {
        self.step
    }

    pub const fn local_address(&self) -> Address {
        self.local_address
    }

    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    pub fn equivocations(&self) -> &[EquivocationEvidence] {
        &self.equivocations
    }

    pub fn qc_for_height(&self, height: u64) -> Option<&QuorumCertificate> {
        self.qcs_by_height.get(&height)
    }

    /// Loads the finalized ML-DSA-87 [`QuorumCertificate`] for `height`, checking the in-memory
    /// cache first and falling back to durable persistent storage (`BLOCK_QCS`) across restarts.
    pub fn load_qc_for_height(
        &self,
        height: u64,
    ) -> Result<Option<QuorumCertificate>, ConsensusError> {
        if let Some(qc) = self.qcs_by_height.get(&height) {
            return Ok(Some(qc.clone()));
        }
        match self.store.get_block_qc(height)? {
            Some(bytes) => Ok(Some(QuorumCertificate::decode_canonical(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Enables dynamic epoch-based Proof-of-Stake validator set rotation every `epoch_length` blocks.
    pub fn set_epoch_length(&mut self, epoch_length: Option<u64>) {
        self.epoch_length = epoch_length.filter(|&e| e > 0);
    }

    pub const fn epoch_length(&self) -> Option<u64> {
        self.epoch_length
    }

    /// Starts `round` at current `height`. If this validator is the round proposer, produces
    /// (or re-proposes `valid_value`) a candidate block, signs the `Proposal`, and emits both
    /// the `Proposal` and our own `Prevote`.
    pub fn start_round(
        &mut self,
        round: u32,
        candidate_txs: Vec<Transaction>,
        timestamp_ms: u64,
    ) -> Result<Vec<ConsensusMessage>, ConsensusError> {
        self.round = round;
        self.step = BftStep::Propose;

        if self.validators.proposer_for(self.height, round).address != self.local_address {
            return Ok(Vec::new());
        }

        let (block, valid_round) = if let Some((_, ref valid_block)) = self.valid_value {
            // Re-propose valid_value per Tendermint Algorithm 1 line 16.
            (valid_block.clone(), self.valid_round)
        } else {
            let tip = self.store.get_tip_block()?;
            let state = self.store.load_world_state()?;
            let ts = timestamp_ms.max(tip.header.timestamp_ms);
            let (blk, _) = produce_block(
                &tip.header,
                &state,
                candidate_txs,
                &self.local_keypair,
                ts,
                &self.config,
            )?;
            (blk, None)
        };

        let proposal = Proposal::sign_new(
            self.config.chain_id,
            round,
            valid_round,
            block,
            &self.local_keypair,
        )?;
        let prop_msg = ConsensusMessage::Proposal(Box::new(proposal.clone()));
        let mut outbound = vec![prop_msg];

        // Process our own proposal so we immediately emit our Prevote.
        let step_res = self.handle_proposal(proposal)?;
        outbound.extend(step_res.outbound);
        Ok(outbound)
    }

    /// Handles a round timeout event (ensuring liveness when a proposer is offline or Byzantine):
    /// - `Propose` -> emit `Prevote(nil)` and move to `Prevote`.
    /// - `Prevote` -> emit `Precommit(nil)` and move to `Precommit`.
    /// - `Precommit` -> advance to `round + 1` (`Propose`).
    pub fn on_timeout(&mut self) -> Result<Vec<ConsensusMessage>, ConsensusError> {
        let mut res = BftStepResult::default();
        let threshold = self.validators.quorum_threshold();

        match self.step {
            BftStep::Propose => {
                self.step = BftStep::Prevote;
                res.outbound
                    .extend(self.cast_vote(VoteType::Prevote, None)?);
                if self
                    .find_vote_quorum(VoteType::Prevote, self.round, threshold)
                    .is_some_and(|(target, _)| target.is_none())
                {
                    self.step = BftStep::Precommit;
                    res.outbound
                        .extend(self.cast_vote(VoteType::Precommit, None)?);
                }
                if self.step == BftStep::Precommit
                    && self
                        .find_vote_quorum(VoteType::Precommit, self.round, threshold)
                        .is_some_and(|(target, _)| target.is_none())
                {
                    self.round = self.round.saturating_add(1);
                    self.step = BftStep::Propose;
                    let cur_round = self.round;
                    self.maybe_prevote_buffered_proposal(cur_round, &mut res)?;
                }
            }
            BftStep::Prevote => {
                self.step = BftStep::Precommit;
                res.outbound
                    .extend(self.cast_vote(VoteType::Precommit, None)?);
                if self
                    .find_vote_quorum(VoteType::Precommit, self.round, threshold)
                    .is_some_and(|(target, _)| target.is_none())
                {
                    self.round = self.round.saturating_add(1);
                    self.step = BftStep::Propose;
                    let cur_round = self.round;
                    self.maybe_prevote_buffered_proposal(cur_round, &mut res)?;
                }
            }
            BftStep::Precommit => {
                self.round = self.round.saturating_add(1);
                self.step = BftStep::Propose;
                let cur_round = self.round;
                self.maybe_prevote_buffered_proposal(cur_round, &mut res)?;
            }
        }
        Ok(res.outbound)
    }

    /// Processes an inbound [`ConsensusMessage`] (Proposal, Vote, or FinalizedBlock).
    pub fn on_message(&mut self, msg: ConsensusMessage) -> Result<BftStepResult, ConsensusError> {
        match msg {
            ConsensusMessage::Proposal(prop) => self.handle_proposal(*prop),
            ConsensusMessage::Vote(vote) => self.handle_vote(vote),
            ConsensusMessage::FinalizedBlock(fb) => {
                // Idempotently ignore gossiped FinalizedBlock announcements for heights we
                // already committed with the exact same block hash.
                if fb.block.header.height < self.height
                    && let Some(existing) =
                        self.store.get_block_by_height(fb.block.header.height)?
                    && existing.hash()? == fb.block.hash()?
                {
                    return Ok(BftStepResult::default());
                }
                let qc = fb.qc.clone();
                let sealed = self.apply_finalized_block(*fb)?;
                Ok(BftStepResult {
                    outbound: Vec::new(),
                    finalized: Some((sealed, qc)),
                    equivocation: None,
                })
            }
        }
    }

    /// Verifies and commits a finalized block with its ML-DSA-87 [`QuorumCertificate`]
    /// (used both for catch-up sync and receiving a finalized block announcement).
    pub fn apply_finalized_block(
        &mut self,
        finalized: FinalizedBlock,
    ) -> Result<SealedBlock, ConsensusError> {
        if !self.validators.contains(&finalized.block.header.proposer) {
            return Err(ConsensusError::UnknownValidator(
                finalized.block.header.proposer,
            ));
        }
        let block_hash = finalized.block.hash()?;
        if finalized.qc.height != finalized.block.header.height
            || finalized.qc.block_hash != block_hash
        {
            return Err(ConsensusError::InvalidBftMessage(
                "FinalizedBlock QC height/hash does not match block".into(),
            ));
        }

        // 1. Verify >2/3 ML-DSA-87 Quorum Certificate independently of P2P transport!
        finalized
            .qc
            .verify(&self.validators, self.config.chain_id)?;

        // 2. Independently validate & execute the block against current persisted state.
        let tip = self.store.get_tip_block()?;
        let current_state = self.store.load_world_state()?;
        let new_state =
            validate_and_apply_block(&tip.header, &current_state, &finalized.block, &self.config)?;

        // 3. Commit block & QC atomically to `redb` and advance consensus height.
        let qc_bytes = finalized.qc.encode_canonical()?;
        self.store.commit_block(&finalized.block, &new_state)?;
        let height = finalized.block.header.height;
        self.store.put_block_qc(height, &qc_bytes)?;
        let round = finalized.qc.round;
        let quorum_signatures = finalized.qc.precommits.len();
        self.qcs_by_height.insert(height, finalized.qc);

        let mut tx_ids = Vec::with_capacity(finalized.block.transactions.len());
        for tx in &finalized.block.transactions {
            tx_ids.push(tx.tx_id()?);
        }

        self.advance_height(height + 1);

        Ok(SealedBlock {
            block: finalized.block,
            finality: FinalityStatus::BftFinalized {
                height,
                round,
                block_hash,
                quorum_signatures,
            },
            tx_ids,
        })
    }

    fn handle_proposal(&mut self, proposal: Proposal) -> Result<BftStepResult, ConsensusError> {
        if proposal.height != self.height {
            return Ok(BftStepResult::default());
        }
        let block_hash = proposal.verify(&self.validators, self.config.chain_id)?;

        // Validate candidate block deterministically against current persisted state.
        let tip = self.store.get_tip_block()?;
        let state = self.store.load_world_state()?;
        let valid_state = validate_and_apply_block(&tip.header, &state, &proposal.block, &self.config);

        let mut result = BftStepResult::default();
        let prop_round = proposal.round;

        if let Ok(new_state) = valid_state {
            self.blocks_by_hash
                .insert(block_hash, (proposal.block.clone(), new_state));
            self.proposals.insert(prop_round, proposal);
            self.maybe_prevote_buffered_proposal(prop_round, &mut result)?;
        } else if prop_round == self.round && self.step == BftStep::Propose {
            // Invalid candidate block -> Prevote(nil).
            self.step = BftStep::Prevote;
            result
                .outbound
                .extend(self.cast_vote(VoteType::Prevote, None)?);
        }

        // Re-check if waiting precommits/prevotes can now finalize with this block body available.
        self.check_quorums(prop_round, &mut result)?;
        Ok(result)
    }

    fn maybe_prevote_buffered_proposal(
        &mut self,
        round: u32,
        result: &mut BftStepResult,
    ) -> Result<bool, ConsensusError> {
        if round != self.round || self.step != BftStep::Propose {
            return Ok(false);
        }
        let Some((block_hash, prop_vr)) = self
            .proposals
            .get(&round)
            .map(|p| p.block.hash().map(|h| (h, p.valid_round)))
            .transpose()?
        else {
            return Ok(false);
        };

        let can_vote_for_block = match self.locked_value {
            None => true,
            Some(locked_hash) if locked_hash == block_hash => true,
            Some(_) => {
                // Tendermint unlock rule: valid_round > locked_round AND polka exists at valid_round.
                prop_vr.is_some_and(|vr| {
                    self.locked_round.is_none_or(|lr| vr > lr) && self.has_polka(vr, block_hash)
                })
            }
        };
        self.step = BftStep::Prevote;
        let target = if can_vote_for_block {
            Some(block_hash)
        } else {
            None
        };
        result
            .outbound
            .extend(self.cast_vote(VoteType::Prevote, target)?);
        Ok(true)
    }

    fn handle_vote(&mut self, vote: Vote) -> Result<BftStepResult, ConsensusError> {
        if vote.height != self.height {
            return Ok(BftStepResult::default());
        }
        vote.verify(&self.validators, self.config.chain_id)?;

        let mut result = BftStepResult::default();
        let v_round = vote.round;
        let v_addr = vote.validator;

        let map = match vote.vote_type {
            VoteType::Prevote => self.prevotes.entry(v_round).or_default(),
            VoteType::Precommit => self.precommits.entry(v_round).or_default(),
        };

        if let Some(existing) = map.get(&v_addr) {
            if existing.block_hash != vote.block_hash {
                // Byzantine double-vote detected! Record verifiable EquivocationEvidence.
                let evidence = EquivocationEvidence {
                    vote_a: existing.clone(),
                    vote_b: vote,
                };
                evidence.verify(&self.validators, self.config.chain_id)?;
                self.equivocations.push(evidence.clone());
                result.equivocation = Some(evidence);
            }
            return Ok(result);
        }

        map.insert(v_addr, vote);

        // If votes for a higher round reach >1/3 (f+1), fast-forward round (Tendermint skip-round rule).
        if v_round > self.round
            && self.round_any_vote_power(v_round) > self.validators.total_voting_power() / 3
        {
            self.round = v_round;
            self.step = BftStep::Propose;
            self.maybe_prevote_buffered_proposal(v_round, &mut result)?;
        }

        self.check_quorums(v_round, &mut result)?;
        Ok(result)
    }

    fn try_finalize_round(
        &mut self,
        round: u32,
        threshold: u64,
        result: &mut BftStepResult,
    ) -> Result<bool, ConsensusError> {
        let Some((Some(hash), votes)) =
            self.find_vote_quorum(VoteType::Precommit, round, threshold)
        else {
            return Ok(false);
        };
        let Some((block, new_state)) = self.blocks_by_hash.get(&hash).cloned() else {
            return Ok(false);
        };

        let qc = QuorumCertificate {
            chain_id: self.config.chain_id,
            height: self.height,
            round,
            block_hash: hash,
            precommits: votes,
        };
        qc.verify(&self.validators, self.config.chain_id)?;

        // Commit block & QC durably to persistent `redb` storage.
        let qc_bytes = qc.encode_canonical()?;
        self.store.commit_block(&block, &new_state)?;
        let committed_height = block.header.height;
        self.store.put_block_qc(committed_height, &qc_bytes)?;
        let quorum_signatures = qc.precommits.len();
        self.qcs_by_height.insert(committed_height, qc.clone());

        let mut tx_ids = Vec::with_capacity(block.transactions.len());
        for tx in &block.transactions {
            tx_ids.push(tx.tx_id()?);
        }

        let sealed = SealedBlock {
            block: block.clone(),
            finality: FinalityStatus::BftFinalized {
                height: committed_height,
                round,
                block_hash: hash,
                quorum_signatures,
            },
            tx_ids,
        };

        result
            .outbound
            .push(ConsensusMessage::FinalizedBlock(Box::new(FinalizedBlock {
                block,
                qc: qc.clone(),
            })));
        result.finalized = Some((sealed, qc));
        self.advance_height(committed_height + 1);
        Ok(true)
    }

    fn check_quorums(
        &mut self,
        initial_round: u32,
        result: &mut BftStepResult,
    ) -> Result<(), ConsensusError> {
        let threshold = self.validators.quorum_threshold();
        let mut round = initial_round;

        loop {
            // 1. Check >2/3 Precommits for a specific block_hash -> FINALIZE!
            if self.try_finalize_round(round, threshold, result)? {
                return Ok(());
            }

            // 2. Check >2/3 Prevotes for a block (polka) at current round -> lock & Precommit(block).
            if round == self.round
                && let Some((target, _)) = self.find_vote_quorum(VoteType::Prevote, round, threshold)
            {
                match target {
                    Some(hash) => {
                        if let Some((block, _)) = self.blocks_by_hash.get(&hash).cloned() {
                            self.valid_value = Some((hash, block));
                            self.valid_round = Some(round);
                            if self.step != BftStep::Precommit {
                                self.locked_value = Some(hash);
                                self.locked_round = Some(round);
                                self.step = BftStep::Precommit;
                                result
                                    .outbound
                                    .extend(self.cast_vote(VoteType::Precommit, Some(hash))?);
                                // Our own Precommit may immediately complete the >2/3 quorum!
                                if self.try_finalize_round(round, threshold, result)? {
                                    return Ok(());
                                }
                            }
                        }
                    }
                    None => {
                        if self.step != BftStep::Precommit {
                            self.step = BftStep::Precommit;
                            result
                                .outbound
                                .extend(self.cast_vote(VoteType::Precommit, None)?);
                        }
                    }
                }
            }

            // 3. If >2/3 Precommits exist for nil at current round -> advance to next round cleanly.
            if round == self.round
                && self
                    .find_vote_quorum(VoteType::Precommit, round, threshold)
                    .is_some_and(|(target, _)| target.is_none())
            {
                let next_round = self.round.saturating_add(1);
                if next_round == self.round {
                    break;
                }
                self.round = next_round;
                self.step = BftStep::Propose;
                self.maybe_prevote_buffered_proposal(next_round, result)?;
                round = next_round;
                continue;
            }

            break;
        }

        Ok(())
    }

    fn cast_vote(
        &mut self,
        vote_type: VoteType,
        block_hash: Option<Hash384>,
    ) -> Result<Vec<ConsensusMessage>, ConsensusError> {
        let key = (self.height, self.round, vote_type);
        if self.own_signed_votes.contains_key(&key) {
            // Anti-self-equivocation guard: NEVER sign two votes at the same (height, round, vote_type).
            return Ok(Vec::new());
        }
        let vote = Vote::sign_new(
            self.config.chain_id,
            self.height,
            self.round,
            vote_type,
            block_hash,
            &self.local_keypair,
        )?;
        if let Some(ref mut wal) = self.wal {
            wal.append_signed_vote(self.height, self.round, vote_type, block_hash)?;
        }
        self.own_signed_votes.insert(key, block_hash);

        // Record our own vote locally as well.
        let map = match vote_type {
            VoteType::Prevote => self.prevotes.entry(self.round).or_default(),
            VoteType::Precommit => self.precommits.entry(self.round).or_default(),
        };
        map.insert(self.local_address, vote.clone());

        Ok(vec![ConsensusMessage::Vote(vote)])
    }

    fn has_polka(&self, round: u32, block_hash: Hash384) -> bool {
        let threshold = self.validators.quorum_threshold();
        self.find_vote_quorum(VoteType::Prevote, round, threshold)
            .is_some_and(|(target, _)| target == Some(block_hash))
    }

    fn round_any_vote_power(&self, round: u32) -> u64 {
        let mut seen = BTreeSet::new();
        if let Some(m) = self.prevotes.get(&round) {
            seen.extend(m.keys().copied());
        }
        if let Some(m) = self.precommits.get(&round) {
            seen.extend(m.keys().copied());
        }
        seen.iter()
            .filter_map(|a| self.validators.get(a))
            .map(|v| v.voting_power)
            .sum()
    }

    fn find_vote_quorum(
        &self,
        vote_type: VoteType,
        round: u32,
        threshold: u64,
    ) -> Option<(Option<Hash384>, Vec<Vote>)> {
        let map = match vote_type {
            VoteType::Prevote => self.prevotes.get(&round)?,
            VoteType::Precommit => self.precommits.get(&round)?,
        };

        let mut tallies: HashMap<Option<Hash384>, (u64, Vec<Vote>)> = HashMap::new();
        for (addr, vote) in map {
            if let Some(info) = self.validators.get(addr) {
                let entry = tallies.entry(vote.block_hash).or_insert((0, Vec::new()));
                entry.0 = entry.0.saturating_add(info.voting_power);
                entry.1.push(vote.clone());
            }
        }

        tallies
            .into_iter()
            .find(|(_, (power, _))| *power >= threshold)
            .map(|(target, (_, votes))| (target, votes))
    }

    fn advance_height(&mut self, next_height: u64) {
        let completed_height = next_height.saturating_sub(1);
        if let Some(epoch) = self.epoch_length
            && epoch > 0
            && completed_height > 0
            && completed_height.is_multiple_of(epoch)
            && let Ok(world_state) = self.store.load_world_state()
            && let Ok(rotated) = validator_set_from_pos_state(&world_state)
        {
            self.validators = rotated;
        }
        self.height = next_height;
        self.round = 0;
        self.step = BftStep::Propose;
        self.locked_value = None;
        self.locked_round = None;
        self.valid_value = None;
        self.valid_round = None;
        self.proposals.clear();
        self.blocks_by_hash.clear();
        self.prevotes.clear();
        self.precommits.clear();
    }
}
