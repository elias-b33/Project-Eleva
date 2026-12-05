//! Crash-Safe Append-Only Consensus Write-Ahead Log (WAL).
//!
//! Persists every vote a Tendermint BFT validator signs with `sync_all()` (fsync) BEFORE
//! the signed vote can be returned for network broadcast. On cold restart after crash or
//! power loss, all previously signed `(height, round, vote_type) -> Option<Hash384>` entries
//! are verified via per-record SHA-384 checksums and loaded back into the anti-self-equivocation
//! guard, preventing honest validators from ever accidentally double-signing.
//!
//! ## Canonical Binary Format
//! - Header: `b"ELEVA-WAL-v1"` (12 bytes exact).
//! - Record (110 bytes fixed):
//!   - `[0..8]`: `height` (`u64` little-endian)
//!   - `[8..12]`: `round` (`u32` little-endian)
//!   - `[12]`: `vote_type` (`0x01` = `Prevote`, `0x02` = `Precommit`)
//!   - `[13]`: `has_hash` (`0x00` = `None`, `0x01` = `Some(Hash384)`)
//!   - `[14..62]`: `block_hash` (48 bytes; all zeros when `has_hash == 0x00`)
//!   - `[62..110]`: `record_sha384` (`raw_sha384(&record[..62])`, 48 bytes)

use crate::bft::VoteType;
use crate::error::ConsensusError;
use eleva_crypto::{Hash384, raw_sha384};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

/// 12-byte magic header written at offset 0 of every Eleva consensus WAL file.
pub const WAL_MAGIC: &[u8; 12] = b"ELEVA-WAL-v1";

/// Unauthenticated payload size per WAL record: `8 + 4 + 1 + 1 + 48 = 62` bytes.
pub const WAL_PAYLOAD_LEN: usize = 62;

/// Total fixed byte size per WAL record: `62-byte payload + 48-byte SHA-384 = 110` bytes.
pub const WAL_RECORD_LEN: usize = WAL_PAYLOAD_LEN + Hash384::LEN;

/// Recovered map of previously signed consensus votes keyed by `(height, round, vote_type)`.
pub type SignedVoteMap = HashMap<(u64, u32, VoteType), Option<Hash384>>;

/// Durable fsynced append-only consensus Write-Ahead Log.
#[derive(Debug)]
pub struct ConsensusWal {
    file: File,
}

#[allow(clippy::result_large_err)]
impl ConsensusWal {
    /// Opens an existing consensus WAL (verifying the 12-byte magic header and every 110-byte
    /// record's SHA-384 integrity checksum fail-closed) or creates and fsyncs a new WAL file
    /// along with any missing parent directories.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<(Self, SignedVoteMap), ConsensusError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                ConsensusError::WalIo(format!(
                    "failed to create WAL parent directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
            .map_err(|e| {
                ConsensusError::WalIo(format!("failed to open WAL '{}': {e}", path.display()))
            })?;

        let mut raw = Vec::new();
        file.read_to_end(&mut raw).map_err(|e| {
            ConsensusError::WalIo(format!("failed to read WAL '{}': {e}", path.display()))
        })?;

        if raw.is_empty() {
            file.write_all(WAL_MAGIC).map_err(|e| {
                ConsensusError::WalIo(format!(
                    "failed to write WAL header '{}': {e}",
                    path.display()
                ))
            })?;
            file.sync_all().map_err(|e| {
                ConsensusError::WalIo(format!(
                    "failed to fsync WAL header '{}': {e}",
                    path.display()
                ))
            })?;
            return Ok((Self { file }, HashMap::new()));
        }

        if raw.len() < WAL_MAGIC.len() {
            return Err(ConsensusError::CorruptedWal(format!(
                "WAL header truncated: {} bytes < {} magic bytes",
                raw.len(),
                WAL_MAGIC.len()
            )));
        }
        if &raw[..WAL_MAGIC.len()] != WAL_MAGIC {
            return Err(ConsensusError::CorruptedWal(
                "WAL magic header mismatch (expected ELEVA-WAL-v1)".into(),
            ));
        }

        let body = &raw[WAL_MAGIC.len()..];
        let (records, remainder) = body.as_chunks::<WAL_RECORD_LEN>();
        if !remainder.is_empty() {
            return Err(ConsensusError::CorruptedWal(format!(
                "WAL contains truncated/partial trailing record ({} payload bytes, remainder {} bytes)",
                body.len(),
                remainder.len()
            )));
        }

        let mut recovered = HashMap::with_capacity(records.len());

        for (idx, rec) in records.iter().enumerate() {
            let expected_digest = raw_sha384(&rec[..WAL_PAYLOAD_LEN]);
            if expected_digest.as_bytes() != &rec[WAL_PAYLOAD_LEN..WAL_RECORD_LEN] {
                return Err(ConsensusError::CorruptedWal(format!(
                    "WAL record {idx} failed SHA-384 integrity checksum verification"
                )));
            }

            let height = u64::from_le_bytes(rec[0..8].try_into().expect("8-byte height slice"));
            let round = u32::from_le_bytes(rec[8..12].try_into().expect("4-byte round slice"));
            let vote_type = VoteType::from_u8(rec[12]).map_err(|e| {
                ConsensusError::CorruptedWal(format!("WAL record {idx} invalid vote_type: {e}"))
            })?;

            let block_hash = match rec[13] {
                0 => {
                    if rec[14..WAL_PAYLOAD_LEN].iter().any(|&b| b != 0) {
                        return Err(ConsensusError::CorruptedWal(format!(
                            "WAL record {idx} has non-zero block_hash bytes when has_hash == 0"
                        )));
                    }
                    None
                }
                1 => {
                    let hash_bytes: [u8; 48] = rec[14..WAL_PAYLOAD_LEN]
                        .try_into()
                        .expect("48-byte block_hash slice");
                    Some(Hash384(hash_bytes))
                }
                other => {
                    return Err(ConsensusError::CorruptedWal(format!(
                        "WAL record {idx} invalid has_hash flag 0x{other:02x}"
                    )));
                }
            };

            let key = (height, round, vote_type);
            if let Some(&prev_hash) = recovered.get(&key)
                && prev_hash != block_hash
            {
                return Err(ConsensusError::CorruptedWal(format!(
                    "WAL record {idx} conflicts with earlier entry for (height={height}, round={round}, vote_type={vote_type:?})"
                )));
            }
            recovered.insert(key, block_hash);
        }

        file.seek(SeekFrom::End(0)).map_err(|e| {
            ConsensusError::WalIo(format!(
                "failed to seek WAL '{}' to EOF: {e}",
                path.display()
            ))
        })?;

        Ok((Self { file }, recovered))
    }

    /// Appends a single authenticated 110-byte signed-vote record and calls `sync_all()` (fsync)
    /// to durable disk before returning.
    pub fn append_signed_vote(
        &mut self,
        height: u64,
        round: u32,
        vote_type: VoteType,
        block_hash: Option<Hash384>,
    ) -> Result<(), ConsensusError> {
        let mut record = [0u8; WAL_RECORD_LEN];
        record[0..8].copy_from_slice(&height.to_le_bytes());
        record[8..12].copy_from_slice(&round.to_le_bytes());
        record[12] = vote_type.to_u8();
        match block_hash {
            Some(hash) => {
                record[13] = 1;
                record[14..WAL_PAYLOAD_LEN].copy_from_slice(hash.as_bytes());
            }
            None => {
                record[13] = 0;
                // record[14..WAL_PAYLOAD_LEN] already zero-initialized.
            }
        }
        let digest = raw_sha384(&record[..WAL_PAYLOAD_LEN]);
        record[WAL_PAYLOAD_LEN..WAL_RECORD_LEN].copy_from_slice(digest.as_bytes());

        self.file
            .seek(SeekFrom::End(0))
            .map_err(|e| ConsensusError::WalIo(format!("failed to seek WAL to EOF: {e}")))?;
        self.file
            .write_all(&record)
            .map_err(|e| ConsensusError::WalIo(format!("failed to append WAL record: {e}")))?;
        self.file
            .sync_all()
            .map_err(|e| ConsensusError::WalIo(format!("failed to fsync WAL record: {e}")))?;
        Ok(())
    }
}
