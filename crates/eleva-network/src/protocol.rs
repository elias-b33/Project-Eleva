//! Wire protocol constants, canonical ECBE sync messages, and length-prefixed
//! `libp2p::request_response::Codec` for Project Eleva (`ELV`).
//!
//! All network payloads are strictly size-bounded before heap allocation and canonically
//! decoded via [`CanonicalCodec`] to prevent memory exhaustion and wire malleability attacks.

use eleva_consensus::{FinalizedBlock, QuorumCertificate};
use eleva_core::{
    Block, CanonicalCodec, CoreError, Decoder, Encoder, MAX_BLOCK_BYTES, PROTOCOL_VERSION_V1,
};
use eleva_crypto::Hash384;
use eleva_crypto::pq_transport::{MAX_PQ_FRAME_CIPHERTEXT, MAX_PQ_HANDSHAKE_BYTES};
use libp2p::StreamProtocol;
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use serde::{Deserialize, Serialize};
use std::io;

/// Gossipsub topic for signed ML-DSA-87 transactions (canonical ECBE [`eleva_core::Transaction`]).
pub const TOPIC_TXS: &str = "/eleva/v1/txs";

/// Gossipsub topic for Tendermint BFT consensus traffic (canonical ECBE [`eleva_consensus::ConsensusMessage`]).
pub const TOPIC_CONSENSUS: &str = "/eleva/v1/consensus";

/// Request-Response stream protocol ID for block & status catch-up synchronization.
pub const SYNC_PROTOCOL: &str = "/eleva/v1/sync/1.0.0";

/// Request-Response stream protocol ID for hybrid Post-Quantum transport handshake and
/// `AES-256-GCM` authenticated session framing (`ML-KEM-1024 + X25519 + ML-DSA-87`).
pub const PQ_TRANSPORT_PROTOCOL: &str = "/eleva/v1/pq/1.0.0";

/// Hard anti-DoS cap on a serialized PQ handshake message (32 KiB).
pub const MAX_PQ_HANDSHAKE_FRAME_BYTES: usize = MAX_PQ_HANDSHAKE_BYTES;

/// Hard anti-DoS cap on a serialized [`PqTransportRequest`] frame (4 MiB ciphertext + framing).
pub const MAX_PQ_TRANSPORT_REQUEST_BYTES: usize = MAX_PQ_FRAME_CIPHERTEXT + 128;

/// Hard anti-DoS cap on a serialized [`PqTransportResponse`] frame (4 MiB ciphertext + framing).
pub const MAX_PQ_TRANSPORT_RESPONSE_BYTES: usize = MAX_PQ_FRAME_CIPHERTEXT + 128;

/// Maximum Gossipsub payload size in bytes (4 MiB — comfortably accommodates 2 MiB ML-DSA-87 blocks + QC).
pub const MAX_GOSSIP_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

/// Hard anti-DoS cap on finalized blocks requested or returned in a single sync RPC.
pub const MAX_SYNC_BLOCKS_PER_REQUEST: usize = 16;

/// Hard cap on a serialized [`SyncRequest`] frame (4 KiB).
pub const MAX_SYNC_REQUEST_BYTES: usize = 4 * 1024;

/// Hard cap on a serialized [`SyncResponse`] frame (8 MiB).
pub const MAX_SYNC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Hard cap on an encoded [`QuorumCertificate`] inside a sync response (1 MiB).
pub const MAX_SYNC_QC_BYTES: usize = 1024 * 1024;

/// Hard cap on UTF-8 error message length inside [`SyncResponse::Error`].
pub const MAX_SYNC_ERROR_BYTES: usize = 512;

/// Byte budget a responder fills with blocks in one [`SyncResponse::Blocks`] (frame cap minus
/// slack for the response header). `MAX_SYNC_BLOCKS_PER_REQUEST` maximal blocks (16 x 2 MiB) do
/// NOT fit into one frame, so responders stop adding blocks once the budget would be exceeded;
/// one maximal block plus a maximal QC always fits.
pub const SYNC_RESPONSE_BYTE_BUDGET: usize = MAX_SYNC_RESPONSE_BYTES - 64 * 1024;

const _: () = assert!(MAX_BLOCK_BYTES + MAX_SYNC_QC_BYTES + 16 <= SYNC_RESPONSE_BYTE_BUDGET);

/// Builds a [`SyncResponse::Blocks`] for `GetBlocks { from_height, max_blocks }` from blocks
/// supplied by `load` (which returns `None` past the local tip), stopping at the first missing
/// height, at [`MAX_SYNC_BLOCKS_PER_REQUEST`], or before the encoded response would exceed
/// [`SYNC_RESPONSE_BYTE_BUDGET`]. At least one available block is always returned, so a
/// requester asking for a single block always makes progress.
pub fn build_blocks_response<F>(from_height: u64, max_blocks: u32, mut load: F) -> SyncResponse
where
    F: FnMut(u64) -> Option<FinalizedBlock>,
{
    let count = (max_blocks as usize).min(MAX_SYNC_BLOCKS_PER_REQUEST);
    // version + tag + u32 count
    let mut used = 1 + 1 + 4;
    let mut blocks = Vec::new();
    for offset in 0..count {
        let Some(height) = from_height.checked_add(offset as u64) else {
            break;
        };
        let Some(fb) = load(height) else {
            break;
        };
        let (Ok(block_bytes), Ok(qc_bytes)) =
            (fb.block.encode_canonical(), fb.qc.encode_canonical())
        else {
            break;
        };
        if qc_bytes.len() > MAX_SYNC_QC_BYTES {
            break;
        }
        let entry = 4 + block_bytes.len() + 4 + qc_bytes.len();
        if !blocks.is_empty() && used + entry > SYNC_RESPONSE_BYTE_BUDGET {
            break;
        }
        used += entry;
        blocks.push(fb);
    }
    SyncResponse::Blocks(blocks)
}

/// Canonical sync request sent over [`SYNC_PROTOCOL`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncRequest {
    /// Query the remote peer's chain identifier, genesis hash, and current finalized tip.
    GetStatus,
    /// Request up to `max_blocks` (capped at [`MAX_SYNC_BLOCKS_PER_REQUEST`]) consecutive
    /// finalized blocks with their ML-DSA-87 Quorum Certificates starting at `from_height`.
    GetBlocks { from_height: u64, max_blocks: u32 },
}

impl CanonicalCodec for SyncRequest {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(PROTOCOL_VERSION_V1);
        match self {
            Self::GetStatus => {
                enc.write_u8(0x01);
                Ok(())
            }
            Self::GetBlocks {
                from_height,
                max_blocks,
            } => {
                if (*max_blocks as usize) > MAX_SYNC_BLOCKS_PER_REQUEST {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "sync_req.max_blocks",
                        actual: *max_blocks as usize,
                        max: MAX_SYNC_BLOCKS_PER_REQUEST,
                    });
                }
                enc.write_u8(0x02);
                enc.write_u64(*from_height);
                enc.write_u32(*max_blocks);
                Ok(())
            }
        }
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("sync_req.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        match dec.read_u8("sync_req.tag")? {
            0x01 => Ok(Self::GetStatus),
            0x02 => {
                let from_height = dec.read_u64("sync_req.from_height")?;
                let max_blocks = dec.read_u32("sync_req.max_blocks")?;
                if (max_blocks as usize) > MAX_SYNC_BLOCKS_PER_REQUEST {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "sync_req.max_blocks",
                        actual: max_blocks as usize,
                        max: MAX_SYNC_BLOCKS_PER_REQUEST,
                    });
                }
                Ok(Self::GetBlocks {
                    from_height,
                    max_blocks,
                })
            }
            other => Err(CoreError::Encoding(format!(
                "unknown sync request tag 0x{other:02x}"
            ))),
        }
    }
}

/// Canonical sync response returned over [`SYNC_PROTOCOL`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncResponse {
    /// Chain identity and finalized tip summary.
    Status {
        chain_id: u64,
        genesis_hash: Hash384,
        tip_height: u64,
        tip_hash: Hash384,
    },
    /// Batch of finalized blocks, each paired with its independently verifiable ML-DSA-87 QC.
    Blocks(Vec<FinalizedBlock>),
    /// Bounded human-readable error message when a peer cannot fulfill a sync request.
    Error(String),
}

impl CanonicalCodec for SyncResponse {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(PROTOCOL_VERSION_V1);
        match self {
            Self::Status {
                chain_id,
                genesis_hash,
                tip_height,
                tip_hash,
            } => {
                enc.write_u8(0x01);
                enc.write_u64(*chain_id);
                enc.write_fixed(genesis_hash.as_bytes());
                enc.write_u64(*tip_height);
                enc.write_fixed(tip_hash.as_bytes());
                Ok(())
            }
            Self::Blocks(blocks) => {
                if blocks.len() > MAX_SYNC_BLOCKS_PER_REQUEST {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "sync_resp.blocks",
                        actual: blocks.len(),
                        max: MAX_SYNC_BLOCKS_PER_REQUEST,
                    });
                }
                enc.write_u8(0x02);
                enc.write_u32(blocks.len() as u32);
                for fb in blocks {
                    // Length-prefix each Block and QC independently so multi-block batches
                    // exceeding MAX_BLOCK_BYTES in aggregate still decode each Block inside
                    // its own strict MAX_BLOCK_BYTES decoder window.
                    let block_bytes = fb.block.encode_canonical()?;
                    enc.write_bytes(&block_bytes)?;
                    let qc_bytes = fb.qc.encode_canonical()?;
                    if qc_bytes.len() > MAX_SYNC_QC_BYTES {
                        return Err(CoreError::SizeLimitExceeded {
                            field: "sync_resp.qc",
                            actual: qc_bytes.len(),
                            max: MAX_SYNC_QC_BYTES,
                        });
                    }
                    enc.write_bytes(&qc_bytes)?;
                }
                Ok(())
            }
            Self::Error(msg) => {
                let bytes = msg.as_bytes();
                if bytes.len() > MAX_SYNC_ERROR_BYTES {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "sync_resp.error",
                        actual: bytes.len(),
                        max: MAX_SYNC_ERROR_BYTES,
                    });
                }
                enc.write_u8(0x03);
                enc.write_bytes(bytes)?;
                Ok(())
            }
        }
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("sync_resp.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        match dec.read_u8("sync_resp.tag")? {
            0x01 => {
                let chain_id = dec.read_u64("sync_resp.chain_id")?;
                let genesis_hash = Hash384(dec.read_fixed::<48>("sync_resp.genesis_hash")?);
                let tip_height = dec.read_u64("sync_resp.tip_height")?;
                let tip_hash = Hash384(dec.read_fixed::<48>("sync_resp.tip_hash")?);
                Ok(Self::Status {
                    chain_id,
                    genesis_hash,
                    tip_height,
                    tip_hash,
                })
            }
            0x02 => {
                let count = dec.read_u32("sync_resp.block_count")? as usize;
                if count > MAX_SYNC_BLOCKS_PER_REQUEST {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "sync_resp.blocks",
                        actual: count,
                        max: MAX_SYNC_BLOCKS_PER_REQUEST,
                    });
                }
                let mut blocks = Vec::with_capacity(count);
                for _ in 0..count {
                    let block_bytes = dec.read_bytes("sync_resp.block", MAX_BLOCK_BYTES)?;
                    let block = Block::decode_canonical(&block_bytes)?;
                    let qc_bytes = dec.read_bytes("sync_resp.qc", MAX_SYNC_QC_BYTES)?;
                    let qc = QuorumCertificate::decode_canonical(&qc_bytes)?;
                    blocks.push(FinalizedBlock { block, qc });
                }
                Ok(Self::Blocks(blocks))
            }
            0x03 => {
                let err_bytes = dec.read_bytes("sync_resp.error", MAX_SYNC_ERROR_BYTES)?;
                let msg = String::from_utf8(err_bytes).map_err(|_| {
                    CoreError::Encoding("sync_resp.error contains invalid UTF-8".into())
                })?;
                Ok(Self::Error(msg))
            }
            other => Err(CoreError::Encoding(format!(
                "unknown sync response tag 0x{other:02x}"
            ))),
        }
    }
}

/// Strict length-prefixed canonical ECBE codec for [`SYNC_PROTOCOL`].
///
/// Wire frame layout: `u32_le(payload_len) || ecbe_payload`.
/// Declared lengths are validated against `max_bytes` *before* allocating memory.
#[derive(Debug, Clone, Default)]
pub struct ElevaSyncCodec;

async fn read_framed<T>(io: &mut T, max_bytes: usize) -> io::Result<Vec<u8>>
where
    T: AsyncRead + Unpin + Send,
{
    let mut len_buf = [0u8; 4];
    io.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "sync frame length must be non-zero",
        ));
    }
    if len > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("sync frame length {len} exceeds maximum {max_bytes} bytes"),
        ));
    }
    let mut payload = vec![0u8; len];
    io.read_exact(&mut payload).await?;
    Ok(payload)
}

async fn write_framed<T>(io: &mut T, payload: &[u8], max_bytes: usize) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot transmit empty sync frame",
        ));
    }
    if payload.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "sync frame length {} exceeds maximum {max_bytes} bytes",
                payload.len()
            ),
        ));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame length exceeds u32"))?;
    io.write_all(&len.to_le_bytes()).await?;
    io.write_all(payload).await?;
    io.flush().await?;
    Ok(())
}

impl request_response::Codec for ElevaSyncCodec {
    type Protocol = StreamProtocol;
    type Request = SyncRequest;
    type Response = SyncResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let payload = read_framed(io, MAX_SYNC_REQUEST_BYTES).await?;
        SyncRequest::decode_canonical(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let payload = read_framed(io, MAX_SYNC_RESPONSE_BYTES).await?;
        SyncResponse::decode_canonical(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let payload = req
            .encode_canonical()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        write_framed(io, &payload, MAX_SYNC_REQUEST_BYTES).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let payload = res
            .encode_canonical()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        write_framed(io, &payload, MAX_SYNC_RESPONSE_BYTES).await
    }
}

/// Canonical hybrid post-quantum transport request sent over [`PQ_TRANSPORT_PROTOCOL`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqTransportRequest {
    /// Serialized [`eleva_crypto::pq_transport::PqHandshakeInit`] (bounded to 32 KiB).
    HandshakeInit(Vec<u8>),
    /// Authenticated `AES-256-GCM` frame bound to an established hybrid PQ session.
    EncryptedFrame {
        session_id: Hash384,
        seq: u64,
        ciphertext: Vec<u8>,
    },
}

impl CanonicalCodec for PqTransportRequest {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(PROTOCOL_VERSION_V1);
        match self {
            Self::HandshakeInit(raw) => {
                if raw.len() > MAX_PQ_HANDSHAKE_FRAME_BYTES {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "pq_req.handshake_init",
                        actual: raw.len(),
                        max: MAX_PQ_HANDSHAKE_FRAME_BYTES,
                    });
                }
                enc.write_u8(0x01);
                enc.write_bytes(raw)?;
                Ok(())
            }
            Self::EncryptedFrame {
                session_id,
                seq,
                ciphertext,
            } => {
                if ciphertext.len() > MAX_PQ_FRAME_CIPHERTEXT {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "pq_req.ciphertext",
                        actual: ciphertext.len(),
                        max: MAX_PQ_FRAME_CIPHERTEXT,
                    });
                }
                enc.write_u8(0x02);
                enc.write_fixed(session_id.as_bytes());
                enc.write_u64(*seq);
                enc.write_bytes(ciphertext)?;
                Ok(())
            }
        }
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("pq_req.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        match dec.read_u8("pq_req.tag")? {
            0x01 => {
                let raw = dec.read_bytes("pq_req.handshake_init", MAX_PQ_HANDSHAKE_FRAME_BYTES)?;
                Ok(Self::HandshakeInit(raw))
            }
            0x02 => {
                let session_id = Hash384(dec.read_fixed::<48>("pq_req.session_id")?);
                let seq = dec.read_u64("pq_req.seq")?;
                let ciphertext = dec.read_bytes("pq_req.ciphertext", MAX_PQ_FRAME_CIPHERTEXT)?;
                Ok(Self::EncryptedFrame {
                    session_id,
                    seq,
                    ciphertext,
                })
            }
            other => Err(CoreError::Encoding(format!(
                "unknown PQ transport request tag 0x{other:02x}"
            ))),
        }
    }
}

/// Canonical hybrid post-quantum transport response returned over [`PQ_TRANSPORT_PROTOCOL`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqTransportResponse {
    /// Serialized [`eleva_crypto::pq_transport::PqHandshakeResponse`] (bounded to 32 KiB).
    HandshakeResponse(Vec<u8>),
    /// Authenticated delivery acknowledgment for an inbound encrypted frame.
    Ack { session_id: Hash384, seq: u64 },
    /// Optional authenticated `AES-256-GCM` response frame bound to the same PQ session.
    EncryptedFrame {
        session_id: Hash384,
        seq: u64,
        ciphertext: Vec<u8>,
    },
    /// Bounded human-readable error message when a peer rejects a PQ frame or handshake.
    Error(String),
}

impl CanonicalCodec for PqTransportResponse {
    fn encode_to(&self, enc: &mut Encoder) -> Result<(), CoreError> {
        enc.write_u8(PROTOCOL_VERSION_V1);
        match self {
            Self::HandshakeResponse(raw) => {
                if raw.len() > MAX_PQ_HANDSHAKE_FRAME_BYTES {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "pq_resp.handshake_response",
                        actual: raw.len(),
                        max: MAX_PQ_HANDSHAKE_FRAME_BYTES,
                    });
                }
                enc.write_u8(0x01);
                enc.write_bytes(raw)?;
                Ok(())
            }
            Self::Ack { session_id, seq } => {
                enc.write_u8(0x02);
                enc.write_fixed(session_id.as_bytes());
                enc.write_u64(*seq);
                Ok(())
            }
            Self::EncryptedFrame {
                session_id,
                seq,
                ciphertext,
            } => {
                if ciphertext.len() > MAX_PQ_FRAME_CIPHERTEXT {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "pq_resp.ciphertext",
                        actual: ciphertext.len(),
                        max: MAX_PQ_FRAME_CIPHERTEXT,
                    });
                }
                enc.write_u8(0x03);
                enc.write_fixed(session_id.as_bytes());
                enc.write_u64(*seq);
                enc.write_bytes(ciphertext)?;
                Ok(())
            }
            Self::Error(msg) => {
                let bytes = msg.as_bytes();
                if bytes.len() > MAX_SYNC_ERROR_BYTES {
                    return Err(CoreError::SizeLimitExceeded {
                        field: "pq_resp.error",
                        actual: bytes.len(),
                        max: MAX_SYNC_ERROR_BYTES,
                    });
                }
                enc.write_u8(0x04);
                enc.write_bytes(bytes)?;
                Ok(())
            }
        }
    }

    fn decode_from(dec: &mut Decoder<'_>) -> Result<Self, CoreError> {
        let version = dec.read_u8("pq_resp.version")?;
        if version != PROTOCOL_VERSION_V1 {
            return Err(CoreError::UnsupportedVersion {
                expected: PROTOCOL_VERSION_V1,
                actual: version,
            });
        }
        match dec.read_u8("pq_resp.tag")? {
            0x01 => {
                let raw =
                    dec.read_bytes("pq_resp.handshake_response", MAX_PQ_HANDSHAKE_FRAME_BYTES)?;
                Ok(Self::HandshakeResponse(raw))
            }
            0x02 => {
                let session_id = Hash384(dec.read_fixed::<48>("pq_resp.session_id")?);
                let seq = dec.read_u64("pq_resp.seq")?;
                Ok(Self::Ack { session_id, seq })
            }
            0x03 => {
                let session_id = Hash384(dec.read_fixed::<48>("pq_resp.session_id")?);
                let seq = dec.read_u64("pq_resp.seq")?;
                let ciphertext = dec.read_bytes("pq_resp.ciphertext", MAX_PQ_FRAME_CIPHERTEXT)?;
                Ok(Self::EncryptedFrame {
                    session_id,
                    seq,
                    ciphertext,
                })
            }
            0x04 => {
                let err_bytes = dec.read_bytes("pq_resp.error", MAX_SYNC_ERROR_BYTES)?;
                let msg = String::from_utf8(err_bytes).map_err(|_| {
                    CoreError::Encoding("pq_resp.error contains invalid UTF-8".into())
                })?;
                Ok(Self::Error(msg))
            }
            other => Err(CoreError::Encoding(format!(
                "unknown PQ transport response tag 0x{other:02x}"
            ))),
        }
    }
}

/// Strict length-prefixed canonical ECBE codec for [`PQ_TRANSPORT_PROTOCOL`].
#[derive(Debug, Clone, Default)]
pub struct ElevaPqCodec;

impl request_response::Codec for ElevaPqCodec {
    type Protocol = StreamProtocol;
    type Request = PqTransportRequest;
    type Response = PqTransportResponse;

    async fn read_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        let payload = read_framed(io, MAX_PQ_TRANSPORT_REQUEST_BYTES).await?;
        PqTransportRequest::decode_canonical(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn read_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let payload = read_framed(io, MAX_PQ_TRANSPORT_RESPONSE_BYTES).await?;
        PqTransportResponse::decode_canonical(&payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    async fn write_request<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let payload = req
            .encode_canonical()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        write_framed(io, &payload, MAX_PQ_TRANSPORT_REQUEST_BYTES).await
    }

    async fn write_response<T>(
        &mut self,
        _protocol: &Self::Protocol,
        io: &mut T,
        res: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let payload = res
            .encode_canonical()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        write_framed(io, &payload, MAX_PQ_TRANSPORT_RESPONSE_BYTES).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::futures::io::Cursor;
    use libp2p::request_response::Codec;

    #[test]
    fn sync_request_canonical_roundtrip_and_bounds() {
        let reqs = [
            SyncRequest::GetStatus,
            SyncRequest::GetBlocks {
                from_height: 1,
                max_blocks: MAX_SYNC_BLOCKS_PER_REQUEST as u32,
            },
        ];
        for req in reqs {
            let bytes = req.encode_canonical().expect("encode sync request");
            let decoded = SyncRequest::decode_canonical(&bytes).expect("decode sync request");
            assert_eq!(decoded, req);

            let mut trailing = bytes.clone();
            trailing.push(0xff);
            assert!(matches!(
                SyncRequest::decode_canonical(&trailing),
                Err(CoreError::TrailingBytes(1))
            ));
        }

        let oversized = SyncRequest::GetBlocks {
            from_height: 1,
            max_blocks: (MAX_SYNC_BLOCKS_PER_REQUEST as u32) + 1,
        };
        assert!(matches!(
            oversized.encode_canonical(),
            Err(CoreError::SizeLimitExceeded { .. })
        ));
    }

    #[test]
    fn sync_response_status_and_error_canonical_roundtrip() {
        let status = SyncResponse::Status {
            chain_id: 0x454C_5641_0000_0002,
            genesis_hash: Hash384([0x11; 48]),
            tip_height: 42,
            tip_hash: Hash384([0x22; 48]),
        };
        let encoded = status.encode_canonical().expect("encode status");
        assert_eq!(
            SyncResponse::decode_canonical(&encoded).expect("decode status"),
            status
        );

        let err = SyncResponse::Error("block height not yet finalized".into());
        let encoded_err = err.encode_canonical().expect("encode error");
        assert_eq!(
            SyncResponse::decode_canonical(&encoded_err).expect("decode error"),
            err
        );

        let too_long = SyncResponse::Error("x".repeat(MAX_SYNC_ERROR_BYTES + 1));
        assert!(matches!(
            too_long.encode_canonical(),
            Err(CoreError::SizeLimitExceeded { .. })
        ));
    }

    #[tokio::test]
    async fn sync_codec_rejects_oversized_length_prefix_without_allocating() {
        let mut codec = ElevaSyncCodec;
        let proto = StreamProtocol::new(SYNC_PROTOCOL);

        // Claim a 2 GiB payload in the 4-byte LE header; must fail immediately with InvalidData.
        let fake_header = (u32::MAX / 2).to_le_bytes().to_vec();
        let mut cursor = Cursor::new(fake_header);
        let err = codec
            .read_response(&proto, &mut cursor)
            .await
            .expect_err("oversized frame must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Zero-length frame must also be rejected.
        let mut zero_cursor = Cursor::new(0u32.to_le_bytes().to_vec());
        let zero_err = codec
            .read_request(&proto, &mut zero_cursor)
            .await
            .expect_err("zero-length frame must be rejected");
        assert_eq!(zero_err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn pq_transport_canonical_roundtrip_and_bounds() {
        let reqs = [
            PqTransportRequest::HandshakeInit(vec![0xAB; 128]),
            PqTransportRequest::EncryptedFrame {
                session_id: Hash384([0x33; 48]),
                seq: 7,
                ciphertext: vec![0xCD; 64],
            },
        ];
        for req in reqs {
            let encoded = req.encode_canonical().expect("encode pq req");
            assert_eq!(
                PqTransportRequest::decode_canonical(&encoded).expect("decode pq req"),
                req
            );
        }

        let resps = [
            PqTransportResponse::HandshakeResponse(vec![0xEF; 128]),
            PqTransportResponse::Ack {
                session_id: Hash384([0x44; 48]),
                seq: 7,
            },
            PqTransportResponse::EncryptedFrame {
                session_id: Hash384([0x44; 48]),
                seq: 8,
                ciphertext: vec![0x99; 48],
            },
            PqTransportResponse::Error("rejected".into()),
        ];
        for resp in resps {
            let encoded = resp.encode_canonical().expect("encode pq resp");
            assert_eq!(
                PqTransportResponse::decode_canonical(&encoded).expect("decode pq resp"),
                resp
            );
        }

        let oversized_hs =
            PqTransportRequest::HandshakeInit(vec![0u8; MAX_PQ_HANDSHAKE_FRAME_BYTES + 1]);
        assert!(matches!(
            oversized_hs.encode_canonical(),
            Err(CoreError::SizeLimitExceeded { .. })
        ));
    }
}
