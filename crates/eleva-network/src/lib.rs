//! Project Eleva (`ELV`) — Post-Quantum-Aware `libp2p` P2P Networking Layer.
//!
//! Provides Gossipsub transaction & Tendermint BFT consensus dissemination
//! (`/eleva/v1/txs`, `/eleva/v1/consensus`), length-prefixed canonical ECBE block/status
//! catch-up synchronization (`/eleva/v1/sync/1.0.0`), Hybrid Post-Quantum Transport
//! Encryption (`/eleva/v1/pq/1.0.0`: `ML-KEM-1024 + X25519 + ML-DSA-87 + HKDF-SHA384 + AES-256-GCM`),
//! chain-scoped Kademlia DHT peer discovery (`/eleva/v1/kad/<chain_id>`), and automatic
//! strike-based connection-layer peer banning (`allow_block_list`) over dual
//! `TCP+Noise+Yamux` and `QUIC` transports via `libp2p 0.57.1`.
//!
//! # Explicit Disclosure: Non-Post-Quantum Transport Dependencies
//!
//! Upstream `libp2p 0.57.1` still relies on classical cryptographic primitives at the
//! transport layer:
//! - `libp2p::identity` uses classical **Ed25519** keys to derive and authenticate `PeerId`.
//! - `libp2p::noise` uses classical **X25519** key exchange over TCP connections.
//! - `libp2p::quic` uses **TLS 1.3** (`rustls`) for UDP transport security.
//!
//! ## Architectural Mitigation (Zero Trust in Transport Identity)
//!
//! `eleva-network` treats libp2p transport identity (`PeerId`, Noise handshakes, and
//! Gossipsub Ed25519 transport envelopes) as **completely untrusted** for blockchain ledger
//! and consensus security:
//! - Every transaction carries its own independent **ML-DSA-87 (NIST FIPS 204)** signature
//!   bound to its `chain_id` and sender address.
//! - Every Tendermint BFT proposal, prevote, precommit, and synced block Quorum Certificate
//!   carries independent **ML-DSA-87 (NIST FIPS 204)** validator signatures verified by
//!   `eleva-consensus` against the canonical `ValidatorSet` before any state mutation.
//! - A future cryptographically relevant quantum computer (CRQC) capable of forging Ed25519
//!   `PeerId`s or breaking classical X25519 transport handshakes still **cannot** forge
//!   transactions, forge blocks, equivocate on behalf of an honest validator, or bypass
//!   ML-DSA-87 Quorum Certificate finality.

pub mod behaviour;
pub mod error;
pub mod identity;
pub mod pq_session;
pub mod protocol;
pub mod service;

pub use behaviour::{ElevaBehaviour, INVALID_MESSAGE_PENALTY_WEIGHT, eleva_peer_score_params};
pub use error::NetworkError;
pub use identity::{P2P_IDENTITY_FILENAME, load_or_create_identity};
pub use libp2p::gossipsub::{MessageAcceptance, MessageId};
pub use libp2p::identity::Keypair as P2pKeypair;
pub use libp2p::{Multiaddr, PeerId, multiaddr, request_response::ResponseChannel};
pub use pq_session::PqSessionManager;
pub use protocol::{
    ElevaPqCodec, ElevaSyncCodec, MAX_GOSSIP_MESSAGE_BYTES, MAX_PQ_HANDSHAKE_FRAME_BYTES,
    MAX_PQ_TRANSPORT_REQUEST_BYTES, MAX_PQ_TRANSPORT_RESPONSE_BYTES, MAX_SYNC_BLOCKS_PER_REQUEST,
    MAX_SYNC_ERROR_BYTES, MAX_SYNC_QC_BYTES, MAX_SYNC_REQUEST_BYTES, MAX_SYNC_RESPONSE_BYTES,
    PQ_TRANSPORT_PROTOCOL, PqTransportRequest, PqTransportResponse, SYNC_PROTOCOL,
    SYNC_RESPONSE_BYTE_BUDGET, SyncRequest, SyncResponse, TOPIC_CONSENSUS, TOPIC_TXS,
    build_blocks_response,
};
pub use service::{
    BOOTNODE_REDIAL_INTERVAL, DEFAULT_MAX_INBOUND_PER_IP, DEFAULT_MAX_PEER_STRIKES,
    DEFAULT_MAX_PEERS, P2pCommand, P2pConfig, P2pEvent, P2pEventStreams, P2pHandle, PqEvent,
    PRIORITY_EVENT_CHANNEL_CAPACITY, TX_COMMAND_CHANNEL_CAPACITY, TX_EVENT_CHANNEL_CAPACITY,
    spawn_p2p, spawn_p2p_prioritized, spawn_p2p_with_peers_counter,
};
