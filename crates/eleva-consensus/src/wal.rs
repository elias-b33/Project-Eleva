//! Crash-Safe Append-Only Consensus Write-Ahead Log (WAL), format v2.
//!
//! Every piece of Tendermint state that a validator must never "forget" across a crash is
//! appended here and made durable with `sync_all()` (fsync) BEFORE the corresponding message
//! can leave the node:
//! - every vote the validator signs (the full signed [`Vote`], so it can be re-broadcast
//!   byte-for-byte instead of being re-signed),
//! - every proposal the validator signs (the full signed [`Proposal`] including its block),
//! - every change of the Tendermint lock (`locked_value`/`locked_round`, which also sets
//!   `valid_value`/`valid_round`) with the full block body,
//! - every change of `valid_value`/`valid_round` without a lock change, with the full block body.
//!
//! On cold restart the engine replays these records for the next height, restores its lock,
//! valid value, own proposal and own votes, and resumes at the highest recorded round.
//!
//! ## Canonical Binary Format (v2)
//! - Header (102 bytes):
//!   - `[0..12]`: magic `b"ELEVA-WAL-v2"`
//!   - `[12..20]`: `chain_id` (`u64` little-endian)
//!   - `[20..54]`: local validator raw address (34 bytes)
//!   - `[54..102]`: `raw_sha384(header[0..54])`
//! - Record (variable length):
//!   - `[0..4]`: `payload_len` (`u32` little-endian, `1..=MAX_WAL_RECORD_PAYLOAD`)
//!   - `[4..8]`: `!payload_len` (`u32` little-endian, self-check of the length field)
//!   - `[8..8+payload_len]`: payload = `kind (u8) || canonical body`
//!   - next 48 bytes: `raw_sha384(record[0..8+payload_len])`
//!
//! ## Recovery rules
//! - A *partial* trailing record (fewer bytes on disk than its frame declares, or a zero-filled
//!   tail) is the signature of a crash during `append`: the record was never fsynced, so the
//!   message it describes was never broadcast. It is truncated away and reported through
//!   [`ConsensusWal::truncated_tail_bytes`].
//! - Any complete record whose checksum fails, any inconsistent length field followed by
//!   non-zero data, any undecodable payload, or any conflicting pair of signed votes fails closed
//!   with [`ConsensusError::CorruptedWal`].
//! - A v1 WAL (`b"ELEVA-WAL-v1"`, which did not record lock state) fails with
//!   [`ConsensusError::UnsupportedWalFormat`].
//! - A WAL bound to a different `chain_id` or validator address fails with
//!   [`ConsensusError::WalBindingMismatch`].
//!
//! An exclusive advisory lock on `<wal>.lock` is held for the lifetime of the [`ConsensusWal`]
//! so two processes can never share one WAL (and therefore one data directory).

#![allow(clippy::result_large_err)]

use crate::bft::{Proposal, Vote, VoteType};
use crate::error::ConsensusError;
use eleva_core::{Block, CanonicalCodec, Decoder, Encoder, MAX_BLOCK_BYTES};
use eleva_crypto::{ADDRESS_RAW_LEN, Address, Hash384, raw_sha384};
use std::collections::HashMap;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// 12-byte magic written at offset 0 of every v2 Eleva consensus WAL file.
pub const WAL_MAGIC: &[u8; 12] = b"ELEVA-WAL-v2";

/// Magic of the legacy v1 WAL format (votes only, no lock state). Rejected on open.
pub const WAL_MAGIC_V1: &[u8; 12] = b"ELEVA-WAL-v1";

/// Total header length: magic + chain_id + validator address + SHA-384 checksum.
pub const WAL_HEADER_LEN: usize = 12 + 8 + ADDRESS_RAW_LEN + Hash384::LEN;

/// Per-record framing overhead: length + inverted length + SHA-384 checksum.
pub const WAL_RECORD_OVERHEAD: usize = 4 + 4 + Hash384::LEN;

/// Maximum record payload (a signed proposal carrying a maximum-size block plus slack).
pub const MAX_WAL_RECORD_PAYLOAD: usize = MAX_BLOCK_BYTES + 64 * 1024;

const KIND_SIGNED_VOTE: u8 = 0x01;
const KIND_SIGNED_PROPOSAL: u8 = 0x02;
const KIND_LOCK: u8 = 0x03;
const KIND_VALID_VALUE: u8 = 0x04;

/// Recovered map of previously signed consensus votes keyed by `(height, round, vote_type)`.
pub type SignedVoteMap = HashMap<(u64, u32, VoteType), Vote>;

/// A single durable consensus WAL record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalRecord {
    /// A vote signed by the local validator (recorded before broadcast).
    SignedVote(Vote),
    /// A proposal signed by the local validator (recorded before broadcast).
    SignedProposal(Proposal),
    /// The validator locked on `block` at `round` (also sets valid value/round).
    Lock {
        height: u64,
        round: u32,
        block: Block,
    },
    /// The validator updated its valid value to `block` at `round` without changing its lock.
    ValidValue {
        height: u64,
        round: u32,
        block: Block,
    },
}

impl WalRecord {
    /// Consensus height this record belongs to.
    pub fn height(&self) -> u64 {
        match self {
            Self::SignedVote(v) => v.height,
            Self::SignedProposal(p) => p.height,
            Self::Lock { height, .. } | Self::ValidValue { height, .. } => *height,
        }
    }

    /// Consensus round this record belongs to.
    pub fn round(&self) -> u32 {
        match self {
            Self::SignedVote(v) => v.round,
            Self::SignedProposal(p) => p.round,
            Self::Lock { round, .. } | Self::ValidValue { round, .. } => *round,
        }
    }

    fn encode_payload(&self) -> Result<Vec<u8>, ConsensusError> {
        let mut enc = Encoder::new();
        match self {
            Self::SignedVote(v) => {
                enc.write_u8(KIND_SIGNED_VOTE);
                v.encode_to(&mut enc)?;
            }
            Self::SignedProposal(p) => {
                enc.write_u8(KIND_SIGNED_PROPOSAL);
                p.encode_to(&mut enc)?;
            }
            Self::Lock {
                height,
                round,
                block,
            } => {
                enc.write_u8(KIND_LOCK);
                enc.write_u64(*height);
                enc.write_u32(*round);
                block.encode_to(&mut enc)?;
            }
            Self::ValidValue {
                height,
                round,
                block,
            } => {
                enc.write_u8(KIND_VALID_VALUE);
                enc.write_u64(*height);
                enc.write_u32(*round);
                block.encode_to(&mut enc)?;
            }
        }
        let payload = enc.into_bytes();
        if payload.len() > MAX_WAL_RECORD_PAYLOAD {
            return Err(ConsensusError::WalIo(format!(
                "WAL record payload of {} bytes exceeds maximum {MAX_WAL_RECORD_PAYLOAD}",
                payload.len()
            )));
        }
        Ok(payload)
    }

    fn decode_payload(payload: &[u8]) -> Result<Self, ConsensusError> {
        let mut dec = Decoder::new(payload);
        let record = match dec.read_u8("wal.kind")? {
            KIND_SIGNED_VOTE => Self::SignedVote(Vote::decode_from(&mut dec)?),
            KIND_SIGNED_PROPOSAL => Self::SignedProposal(Proposal::decode_from(&mut dec)?),
            KIND_LOCK => Self::Lock {
                height: dec.read_u64("wal.lock.height")?,
                round: dec.read_u32("wal.lock.round")?,
                block: Block::decode_from(&mut dec)?,
            },
            KIND_VALID_VALUE => Self::ValidValue {
                height: dec.read_u64("wal.valid.height")?,
                round: dec.read_u32("wal.valid.round")?,
                block: Block::decode_from(&mut dec)?,
            },
            other => {
                return Err(ConsensusError::CorruptedWal(format!(
                    "unknown WAL record kind 0x{other:02x}"
                )));
            }
        };
        dec.finish()?;
        Ok(record)
    }

    fn encode_frame(&self) -> Result<Vec<u8>, ConsensusError> {
        let payload = self.encode_payload()?;
        let len = u32::try_from(payload.len())
            .map_err(|_| ConsensusError::WalIo("WAL record length exceeds u32".into()))?;
        let mut frame = Vec::with_capacity(WAL_RECORD_OVERHEAD + payload.len());
        frame.extend_from_slice(&len.to_le_bytes());
        frame.extend_from_slice(&(!len).to_le_bytes());
        frame.extend_from_slice(&payload);
        let digest = raw_sha384(&frame);
        frame.extend_from_slice(digest.as_bytes());
        Ok(frame)
    }
}

fn encode_header(chain_id: u64, validator: &Address) -> [u8; WAL_HEADER_LEN] {
    let mut header = [0u8; WAL_HEADER_LEN];
    header[..12].copy_from_slice(WAL_MAGIC);
    header[12..20].copy_from_slice(&chain_id.to_le_bytes());
    header[20..20 + ADDRESS_RAW_LEN].copy_from_slice(validator.as_bytes());
    let body_len = 20 + ADDRESS_RAW_LEN;
    let digest = raw_sha384(&header[..body_len]);
    header[body_len..].copy_from_slice(digest.as_bytes());
    header
}

fn io_err(what: &str, path: &Path, e: std::io::Error) -> ConsensusError {
    ConsensusError::WalIo(format!("{what} '{}': {e}", path.display()))
}

/// fsyncs the directory containing `path` so a newly created or renamed entry is durable.
fn fsync_parent_dir(path: &Path) -> Result<(), ConsensusError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    #[cfg(unix)]
    {
        let dir =
            File::open(&parent).map_err(|e| io_err("failed to open WAL directory", &parent, e))?;
        dir.sync_all()
            .map_err(|e| io_err("failed to fsync WAL directory", &parent, e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
    }
    Ok(())
}

/// Parses the record region of a WAL. Returns the records and the byte length of the valid
/// prefix (header + complete records). Bytes after the valid prefix are a torn tail.
fn parse_records(raw: &[u8]) -> Result<(Vec<WalRecord>, usize), ConsensusError> {
    let mut records = Vec::new();
    let mut offset = WAL_HEADER_LEN;
    loop {
        let remaining = raw.len() - offset;
        if remaining == 0 {
            break;
        }
        let tail = &raw[offset..];
        if remaining < 8 || tail.iter().all(|&b| b == 0) {
            // Partial frame header or zero-filled tail: a crash during append.
            break;
        }
        let len = u32::from_le_bytes(tail[0..4].try_into().expect("4-byte len"));
        let inv = u32::from_le_bytes(tail[4..8].try_into().expect("4-byte inv len"));
        if len != !inv {
            return Err(ConsensusError::CorruptedWal(format!(
                "WAL record {} at offset {offset} has an inconsistent length field",
                records.len()
            )));
        }
        let len = len as usize;
        if len == 0 || len > MAX_WAL_RECORD_PAYLOAD {
            return Err(ConsensusError::CorruptedWal(format!(
                "WAL record {} at offset {offset} declares invalid payload length {len}",
                records.len()
            )));
        }
        let total = 8 + len + Hash384::LEN;
        if remaining < total {
            // Partial trailing record: never fsynced, therefore never broadcast.
            break;
        }
        let digest = raw_sha384(&tail[..8 + len]);
        if digest.as_bytes() != &tail[8 + len..total] {
            return Err(ConsensusError::CorruptedWal(format!(
                "WAL record {} at offset {offset} failed SHA-384 integrity checksum verification",
                records.len()
            )));
        }
        let record = WalRecord::decode_payload(&tail[8..8 + len]).map_err(|e| {
            ConsensusError::CorruptedWal(format!(
                "WAL record {} at offset {offset} is undecodable: {e}",
                records.len()
            ))
        })?;
        records.push(record);
        offset += total;
    }
    Ok((records, offset))
}

/// Durable fsynced append-only consensus Write-Ahead Log bound to one chain and one validator.
#[derive(Debug)]
pub struct ConsensusWal {
    path: PathBuf,
    file: File,
    _lock: File,
    chain_id: u64,
    validator: Address,
    record_count: usize,
    min_record_height: Option<u64>,
    truncated_tail_bytes: u64,
}

#[allow(clippy::result_large_err)]
impl ConsensusWal {
    /// Opens (or creates) the WAL at `path` bound to `chain_id` and `validator`.
    ///
    /// Takes an exclusive lock on `<path>.lock`, verifies the header, truncates a torn trailing
    /// record, fails closed on any other corruption, and returns every recovered record in
    /// append order.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        chain_id: u64,
        validator: Address,
    ) -> Result<(Self, Vec<WalRecord>), ConsensusError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| io_err("failed to create WAL parent directory", parent, e))?;
        }

        let lock_path = {
            let mut p = path.clone().into_os_string();
            p.push(".lock");
            PathBuf::from(p)
        };
        let lock_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| io_err("failed to open WAL lock file", &lock_path, e))?;
        match lock_file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(ConsensusError::WalLocked(format!(
                    "'{}' is locked by another process; another elevad instance is using this data directory",
                    lock_path.display()
                )));
            }
            Err(TryLockError::Error(e)) => {
                return Err(io_err("failed to lock WAL lock file", &lock_path, e));
            }
        }

        let existed = path.exists();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| io_err("failed to open WAL", &path, e))?;

        let mut raw = Vec::new();
        file.read_to_end(&mut raw)
            .map_err(|e| io_err("failed to read WAL", &path, e))?;

        if raw.is_empty() {
            let header = encode_header(chain_id, &validator);
            file.write_all(&header)
                .map_err(|e| io_err("failed to write WAL header", &path, e))?;
            file.sync_all()
                .map_err(|e| io_err("failed to fsync WAL header", &path, e))?;
            if !existed {
                fsync_parent_dir(&path)?;
            }
            return Ok((
                Self {
                    path,
                    file,
                    _lock: lock_file,
                    chain_id,
                    validator,
                    record_count: 0,
                    min_record_height: None,
                    truncated_tail_bytes: 0,
                },
                Vec::new(),
            ));
        }

        if raw.len() >= WAL_MAGIC_V1.len() && &raw[..WAL_MAGIC_V1.len()] == WAL_MAGIC_V1 {
            return Err(ConsensusError::UnsupportedWalFormat(format!(
                "'{}' is a v1 consensus WAL, which did not record Tendermint lock state and cannot be \
                 upgraded safely. Stop the node, keep a copy of the file, and only delete it once this \
                 validator's chain has advanced past every height recorded in it",
                path.display()
            )));
        }
        if raw.len() < WAL_MAGIC.len() || &raw[..WAL_MAGIC.len()] != WAL_MAGIC {
            return Err(ConsensusError::CorruptedWal(
                "WAL magic header mismatch (expected ELEVA-WAL-v2)".into(),
            ));
        }
        if raw.len() < WAL_HEADER_LEN {
            return Err(ConsensusError::CorruptedWal(format!(
                "WAL header truncated: {} bytes < {WAL_HEADER_LEN} header bytes",
                raw.len()
            )));
        }
        let body_len = 20 + ADDRESS_RAW_LEN;
        if raw_sha384(&raw[..body_len]).as_bytes() != &raw[body_len..WAL_HEADER_LEN] {
            return Err(ConsensusError::CorruptedWal(
                "WAL header failed SHA-384 integrity checksum verification".into(),
            ));
        }
        let stored_chain = u64::from_le_bytes(raw[12..20].try_into().expect("8-byte chain id"));
        if stored_chain != chain_id {
            return Err(ConsensusError::WalBindingMismatch(format!(
                "WAL '{}' belongs to chain_id 0x{stored_chain:016x}, node runs chain_id 0x{chain_id:016x}",
                path.display()
            )));
        }
        if &raw[20..20 + ADDRESS_RAW_LEN] != validator.as_bytes() {
            return Err(ConsensusError::WalBindingMismatch(format!(
                "WAL '{}' belongs to a different validator key than {validator}",
                path.display()
            )));
        }

        let (records, valid_len) = parse_records(&raw)?;

        // Sanity: every record must have been produced by this validator on this chain, and no
        // two signed votes may conflict.
        let mut seen_votes: HashMap<(u64, u32, VoteType), Option<Hash384>> = HashMap::new();
        let mut seen_proposals: HashMap<(u64, u32), Hash384> = HashMap::new();
        for (idx, rec) in records.iter().enumerate() {
            match rec {
                WalRecord::SignedVote(v) => {
                    if v.validator != validator || v.chain_id != chain_id {
                        return Err(ConsensusError::CorruptedWal(format!(
                            "WAL record {idx} holds a vote that was not signed by this validator on this chain"
                        )));
                    }
                    let key = (v.height, v.round, v.vote_type);
                    if let Some(prev) = seen_votes.get(&key)
                        && *prev != v.block_hash
                    {
                        return Err(ConsensusError::CorruptedWal(format!(
                            "WAL record {idx} conflicts with earlier entry for (height={}, round={}, vote_type={:?})",
                            v.height, v.round, v.vote_type
                        )));
                    }
                    seen_votes.insert(key, v.block_hash);
                }
                WalRecord::SignedProposal(p) => {
                    if p.proposer != validator || p.chain_id != chain_id {
                        return Err(ConsensusError::CorruptedWal(format!(
                            "WAL record {idx} holds a proposal that was not signed by this validator on this chain"
                        )));
                    }
                    let hash = p.block.hash()?;
                    if let Some(prev) = seen_proposals.insert((p.height, p.round), hash)
                        && prev != hash
                    {
                        return Err(ConsensusError::CorruptedWal(format!(
                            "WAL record {idx} conflicts with an earlier own proposal at (height={}, round={})",
                            p.height, p.round
                        )));
                    }
                }
                WalRecord::Lock { block, height, .. }
                | WalRecord::ValidValue { block, height, .. } => {
                    if block.header.height != *height || block.header.chain_id != chain_id {
                        return Err(ConsensusError::CorruptedWal(format!(
                            "WAL record {idx} holds a lock/valid block that does not match its height or chain"
                        )));
                    }
                }
            }
        }

        let mut truncated_tail_bytes = 0u64;
        if valid_len < raw.len() {
            truncated_tail_bytes = (raw.len() - valid_len) as u64;
            file.set_len(valid_len as u64)
                .map_err(|e| io_err("failed to truncate torn WAL tail", &path, e))?;
            file.sync_all()
                .map_err(|e| io_err("failed to fsync truncated WAL", &path, e))?;
        }

        file.seek(SeekFrom::End(0))
            .map_err(|e| io_err("failed to seek WAL to EOF", &path, e))?;

        let min_record_height = records.iter().map(WalRecord::height).min();
        Ok((
            Self {
                path,
                file,
                _lock: lock_file,
                chain_id,
                validator,
                record_count: records.len(),
                min_record_height,
                truncated_tail_bytes,
            },
            records,
        ))
    }

    /// Number of bytes of a torn trailing record that were truncated when this WAL was opened
    /// (`0` when the WAL was clean). Callers should log a warning when this is non-zero.
    pub const fn truncated_tail_bytes(&self) -> u64 {
        self.truncated_tail_bytes
    }

    /// Number of records currently in the WAL.
    pub const fn record_count(&self) -> usize {
        self.record_count
    }

    /// Path of the WAL file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends `record` and fsyncs it before returning.
    pub fn append(&mut self, record: &WalRecord) -> Result<(), ConsensusError> {
        let frame = record.encode_frame()?;
        self.file
            .seek(SeekFrom::End(0))
            .map_err(|e| ConsensusError::WalIo(format!("failed to seek WAL to EOF: {e}")))?;
        self.file
            .write_all(&frame)
            .map_err(|e| ConsensusError::WalIo(format!("failed to append WAL record: {e}")))?;
        self.file
            .sync_all()
            .map_err(|e| ConsensusError::WalIo(format!("failed to fsync WAL record: {e}")))?;
        self.record_count += 1;
        let h = record.height();
        self.min_record_height = Some(self.min_record_height.map_or(h, |m| m.min(h)));
        Ok(())
    }

    /// Appends a signed vote record and fsyncs it before returning.
    pub fn append_signed_vote(&mut self, vote: &Vote) -> Result<(), ConsensusError> {
        self.append(&WalRecord::SignedVote(vote.clone()))
    }

    /// Atomically rewrites the WAL keeping only records at `height >= min_height`
    /// (write to `<wal>.compact`, fsync, rename over the WAL, fsync the directory).
    ///
    /// Returns the number of records removed. A no-op when nothing is below `min_height`.
    pub fn prune_below(&mut self, min_height: u64) -> Result<usize, ConsensusError> {
        if self.min_record_height.is_none_or(|m| m >= min_height) {
            return Ok(0);
        }
        let mut raw = Vec::new();
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| ConsensusError::WalIo(format!("failed to seek WAL: {e}")))?;
        self.file
            .read_to_end(&mut raw)
            .map_err(|e| ConsensusError::WalIo(format!("failed to read WAL: {e}")))?;
        let (records, _) = parse_records(&raw)?;
        let retained: Vec<WalRecord> = records
            .into_iter()
            .filter(|r| r.height() >= min_height)
            .collect();
        let removed = self.record_count.saturating_sub(retained.len());

        let tmp_path = {
            let mut p = self.path.clone().into_os_string();
            p.push(".compact");
            PathBuf::from(p)
        };
        let mut tmp = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| io_err("failed to create WAL compaction file", &tmp_path, e))?;
        tmp.write_all(&encode_header(self.chain_id, &self.validator))
            .map_err(|e| io_err("failed to write WAL compaction header", &tmp_path, e))?;
        for rec in &retained {
            tmp.write_all(&rec.encode_frame()?)
                .map_err(|e| io_err("failed to write WAL compaction record", &tmp_path, e))?;
        }
        tmp.sync_all()
            .map_err(|e| io_err("failed to fsync WAL compaction file", &tmp_path, e))?;
        std::fs::rename(&tmp_path, &self.path)
            .map_err(|e| io_err("failed to install compacted WAL", &self.path, e))?;
        // The rename must be durable before any further append lands in the new inode.
        fsync_parent_dir(&self.path)?;
        tmp.seek(SeekFrom::End(0))
            .map_err(|e| io_err("failed to seek compacted WAL", &self.path, e))?;
        self.file = tmp;
        self.record_count = retained.len();
        self.min_record_height = retained.iter().map(WalRecord::height).min();
        Ok(removed)
    }
}
