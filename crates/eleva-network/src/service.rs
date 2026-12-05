//! Asynchronous `libp2p` P2P service task, command handle, and event stream.
//!
//! # Back-pressure and prioritisation
//!
//! Transaction gossip must never be able to stall consensus. The service therefore keeps
//! separate bounded queues:
//! - inbound: a *priority* event queue (consensus gossip, sync, peer events) and a *transaction*
//!   event queue. When a queue is full the event is dropped (and its gossip message reported
//!   `Ignore`d) instead of blocking the swarm.
//! - outbound: a priority command channel (consensus broadcasts, sync, validation results,
//!   control) and a transaction broadcast channel that never blocks the caller
//!   ([`P2pHandle::broadcast_tx`] drops when full). The swarm loop polls priority commands first.
//!
//! # Gossip validation and peer scoring
//!
//! Gossipsub runs with `validate_messages`: a received message is forwarded only after it was
//! reported `Accept`. Malformed frames are `Reject`ed by the service itself (lowering the
//! sender's gossipsub peer score). With [`P2pConfig::application_validation`] the node reports
//! the result of its own (signature/state) validation through
//! [`P2pHandle::report_validation`] / [`P2pHandle::report_tx_validation`]; otherwise decodable
//! messages are accepted automatically.
//!
//! # Connection limits
//!
//! At most [`P2pConfig::max_inbound_per_ip`] inbound connections are accepted per remote IP
//! (loopback exempt), and at most [`P2pConfig::max_peers`] non-reserved peers. Reserved peers
//! ([`P2pConfig::reserved_peers`] plus every bootnode) are always admitted and do not count
//! against `max_peers`, so connection floods cannot crowd validators out.
//!
//! # Strike-based banning
//!
//! Independently of gossipsub scoring (which only stops *forwarding* a peer's gossip), a peer
//! that sends an oversized or undecodable gossip frame, an invalid hybrid PQ handshake or frame,
//! or that the node reports through [`P2pHandle::report_peer_misbehavior`], receives a strike.
//! At [`P2pConfig::max_peer_strikes`] strikes it is added to the connection-layer `block_list`,
//! removed from Kademlia and disconnected; [`P2pHandle::unban_peer`] lifts the ban.
//!
//! # Discovery and the hybrid PQ tunnel
//!
//! Kademlia (`/eleva/v1/kad/<chain_id>`, server mode) learns peer addresses from `identify`; it
//! does not dial on its own. The `/eleva/v1/pq/1.0.0` request-response protocol establishes
//! `ML-KEM-1024 + X25519 + ML-DSA-87` sessions on request ([`P2pHandle::establish_pq_session`])
//! and carries AEAD-encrypted payloads handed to [`P2pHandle::send_pq_encrypted`]. Gossip,
//! consensus and sync traffic do NOT use this tunnel: they travel over the ordinary libp2p
//! (Noise / QUIC-TLS) channels.

use crate::behaviour::{ElevaBehaviour, ElevaBehaviourEvent};
use crate::error::NetworkError;
use crate::pq_session::PqSessionManager;
use crate::protocol::{
    MAX_GOSSIP_MESSAGE_BYTES, MAX_PQ_HANDSHAKE_FRAME_BYTES, PqTransportRequest,
    PqTransportResponse, SyncRequest, SyncResponse, TOPIC_CONSENSUS, TOPIC_TXS,
};
use eleva_consensus::ConsensusMessage;
use eleva_core::{CanonicalCodec, Transaction};
use eleva_crypto::pq_transport::{PqEncryptedFrame, PqHandshakeInit, PqHandshakeResponse};
use eleva_crypto::{Address, Hash384, KeyPair, SignatureAlgorithm};
use futures_util::StreamExt;
use libp2p::core::ConnectedPoint;
use libp2p::gossipsub::{self, IdentTopic, MessageAcceptance, MessageId, TopicHash};
use libp2p::identify;
use libp2p::identity::Keypair;
use libp2p::kad;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, InboundFailure, OutboundRequestId, ResponseChannel};
use libp2p::swarm::{ConnectionId, ListenError, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, trace, warn};

/// Default maximum unique (non-reserved) peers permitted simultaneously.
pub const DEFAULT_MAX_PEERS: usize = 50;

/// Default maximum simultaneous inbound connections accepted from a single remote IP address
/// (loopback addresses and reserved peers are exempt).
pub const DEFAULT_MAX_INBOUND_PER_IP: usize = 4;

/// Default number of protocol or signature misbehavior strikes before a peer is banned.
pub const DEFAULT_MAX_PEER_STRIKES: u32 = 3;

/// Capacity of the dedicated hybrid PQ transport broadcast event channel.
const PQ_EVENT_CHANNEL_CAPACITY: usize = 1024;

/// Anti-DoS cap on queued outbound encrypted PQ frames waiting for per-peer in-order ACKs.
const MAX_QUEUED_PQ_FRAMES_PER_PEER: usize = 256;

/// Soft cap on disconnected peers retained in the strike table (anti-Sybil memory bound).
const MAX_TRACKED_STRIKE_PEERS: usize = 4096;

/// Capacity of the priority command channel (consensus broadcasts, sync, control).
const COMMAND_CHANNEL_CAPACITY: usize = 1024;

/// Capacity of the transaction broadcast/validation command channel.
pub const TX_COMMAND_CHANNEL_CAPACITY: usize = 1024;

/// Capacity of the priority inbound event queue (consensus gossip, sync, peer events).
pub const PRIORITY_EVENT_CHANNEL_CAPACITY: usize = 4096;

/// Capacity of the inbound transaction gossip queue.
pub const TX_EVENT_CHANNEL_CAPACITY: usize = 2048;

/// Capacity of the merged event channel returned by the single-receiver spawn functions.
const MERGED_EVENT_CHANNEL_CAPACITY: usize = 256;

/// Maximum peer listen addresses stored per `identify` message (anti-memory-spam bound).
const MAX_IDENTIFY_ADDRS_PER_PEER: usize = 8;

/// Bootnode reconnect cadence when a node has configured bootnodes and zero peers.
const BOOTNODE_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Cadence at which bootnodes that are not currently connected are redialed even while other
/// peers are connected (a node must not stay partitioned from its bootnodes forever just because
/// it still has one unrelated peer).
pub const BOOTNODE_REDIAL_INTERVAL: Duration = Duration::from_secs(30);

/// Upper bound on outstanding outbound sync requests tracked for failure attribution.
const MAX_TRACKED_SYNC_REQUESTS: usize = 1024;

/// Configuration for [`spawn_p2p`].
#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub listen_addrs: Vec<Multiaddr>,
    pub bootnodes: Vec<Multiaddr>,
    pub chain_id: u64,
    /// Maximum simultaneously connected non-reserved peers.
    pub max_peers: usize,
    /// Maximum simultaneous inbound connections per remote IP (loopback exempt).
    pub max_inbound_per_ip: usize,
    /// Peers that are always admitted (e.g. known validators). Bootnodes are added implicitly.
    pub reserved_peers: Vec<PeerId>,
    /// Transport identity. `None` generates an ephemeral one (a new `PeerId` on every start);
    /// nodes should use [`crate::load_or_create_identity`].
    pub identity: Option<Keypair>,
    /// If `true`, gossip messages are only forwarded once the node reports them accepted via
    /// [`P2pHandle::report_validation`] / [`P2pHandle::report_tx_validation`]. If `false`, the
    /// service accepts every message that decodes.
    pub application_validation: bool,
    /// Misbehavior strikes after which a peer is banned (`block_list`) and disconnected.
    pub max_peer_strikes: u32,
    /// Optional `ML-DSA-87` node transport identity keypair for hybrid PQ handshakes.
    /// When `None`, [`spawn_p2p`] generates a fresh ephemeral `ML-DSA-87` transport keypair.
    pub pq_identity_keypair: Option<KeyPair>,
}

impl P2pConfig {
    /// Creates a new configuration for `chain_id` with [`DEFAULT_MAX_PEERS`],
    /// [`DEFAULT_MAX_INBOUND_PER_IP`], [`DEFAULT_MAX_PEER_STRIKES`], an ephemeral identity and
    /// service-level validation only.
    pub fn new(chain_id: u64, listen_addrs: Vec<Multiaddr>, bootnodes: Vec<Multiaddr>) -> Self {
        Self {
            listen_addrs,
            bootnodes,
            chain_id,
            ..Self::default()
        }
    }

    /// Overrides the maximum misbehavior strikes permitted before banning a peer.
    pub const fn with_max_peer_strikes(mut self, max_peer_strikes: u32) -> Self {
        self.max_peer_strikes = max_peer_strikes;
        self
    }

    /// Configures an explicit `ML-DSA-87` node transport identity keypair for hybrid PQ sessions.
    pub fn with_pq_identity_keypair(mut self, keypair: KeyPair) -> Self {
        self.pq_identity_keypair = Some(keypair);
        self
    }
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            listen_addrs: Vec::new(),
            bootnodes: Vec::new(),
            chain_id: eleva_crypto::Network::Testnet.chain_id(),
            max_peers: DEFAULT_MAX_PEERS,
            max_inbound_per_ip: DEFAULT_MAX_INBOUND_PER_IP,
            reserved_peers: Vec::new(),
            identity: None,
            application_validation: false,
            max_peer_strikes: DEFAULT_MAX_PEER_STRIKES,
            pq_identity_keypair: None,
        }
    }
}

/// Commands issued by the local node runtime to the background P2P Swarm task.
#[derive(Debug)]
pub enum P2pCommand {
    BroadcastTx(Transaction),
    BroadcastConsensus(ConsensusMessage),
    Dial(Multiaddr),
    RequestSync {
        peer: PeerId,
        request: SyncRequest,
    },
    RespondSync {
        channel: ResponseChannel<SyncResponse>,
        response: SyncResponse,
    },
    /// Closes all connections to `peer` (e.g. a peer serving a different chain).
    DisconnectPeer(PeerId),
    /// Reports the node's validation result for a received gossip message.
    ReportValidation {
        message_id: MessageId,
        source: PeerId,
        acceptance: MessageAcceptance,
    },
    EstablishPqSession {
        peer: PeerId,
    },
    SendPqEncrypted {
        peer: PeerId,
        payload: Vec<u8>,
    },
    ReportPeerMisbehavior {
        peer: PeerId,
        reason: String,
    },
    UnbanPeer(PeerId),
    Shutdown,
}

/// Events emitted by the P2P Swarm task to the local node runtime.
#[derive(Debug)]
pub enum P2pEvent {
    ListeningOn(Multiaddr),
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    /// `peer` reached the strike limit and was banned and disconnected.
    PeerBanned {
        peer: PeerId,
        reason: String,
    },
    GossipTransaction {
        from: PeerId,
        tx: Transaction,
        /// Gossipsub message id to pass to [`P2pHandle::report_tx_validation`].
        message_id: MessageId,
    },
    GossipConsensus {
        from: PeerId,
        message: ConsensusMessage,
        /// Gossipsub message id to pass to [`P2pHandle::report_validation`].
        message_id: MessageId,
    },
    SyncRequestReceived {
        peer: PeerId,
        request: SyncRequest,
        channel: ResponseChannel<SyncResponse>,
    },
    SyncResponseReceived {
        peer: PeerId,
        response: SyncResponse,
    },
    /// An outbound sync request failed (timeout, I/O error, oversized/undecodable response,
    /// unsupported protocol); the requester should retry elsewhere or with a smaller batch.
    SyncRequestFailed {
        peer: PeerId,
        request: SyncRequest,
        error: String,
    },
}

/// Hybrid Post-Quantum transport events emitted on the dedicated PQ broadcast channel
/// (subscribed via [`P2pHandle::pq_events_subscribe`]).
///
/// Kept on a dedicated channel alongside [`P2pEvent`] so existing callers matching
/// [`P2pEvent`] exhaustively retain source compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqEvent {
    /// A hybrid `ML-KEM-1024 + X25519 + ML-DSA-87` transport tunnel was established with `peer`.
    SessionEstablished {
        peer: PeerId,
        peer_address: Address,
        session_id: Hash384,
    },
    /// An `AES-256-GCM` authenticated payload was decrypted from `from` over `session_id`.
    EncryptedMessage {
        from: PeerId,
        session_id: Hash384,
        payload: Vec<u8>,
    },
}

/// Separate inbound event queues returned by [`spawn_p2p_prioritized`].
#[derive(Debug)]
pub struct P2pEventStreams {
    /// Consensus gossip, sync traffic and peer/listener events.
    pub priority: mpsc::Receiver<P2pEvent>,
    /// Transaction gossip only ([`P2pEvent::GossipTransaction`]).
    pub transactions: mpsc::Receiver<P2pEvent>,
}

/// Thread-safe, clonable control handle to a running Project Eleva P2P Swarm task.
#[derive(Clone, Debug)]
pub struct P2pHandle {
    local_peer_id: PeerId,
    local_pq_address: Address,
    active_peers: Arc<AtomicUsize>,
    gossip_ready_peers: Arc<AtomicUsize>,
    banned_peers: Arc<AtomicUsize>,
    kademlia_routing_peers: Arc<AtomicUsize>,
    denied_connections: Arc<AtomicUsize>,
    pq_sessions: Arc<AtomicUsize>,
    pq_event_tx: broadcast::Sender<PqEvent>,
    cmd_tx: mpsc::Sender<P2pCommand>,
    tx_cmd_tx: mpsc::Sender<P2pCommand>,
}

impl P2pHandle {
    /// Returns this node's libp2p transport [`PeerId`].
    ///
    /// Note: `PeerId` is derived from an upstream Ed25519 key and is **not** trusted for
    /// ledger or consensus authorization (all ledger objects carry ML-DSA-87 signatures).
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    /// Returns the Eleva address derived from this node's `ML-DSA-87` PQ transport identity key.
    pub const fn local_pq_address(&self) -> Address {
        self.local_pq_address
    }

    /// Returns the current number of active established hybrid PQ transport sessions.
    pub fn pq_session_count(&self) -> usize {
        self.pq_sessions.load(Ordering::Relaxed)
    }

    /// Subscribes to hybrid PQ transport events ([`PqEvent::SessionEstablished`] and
    /// [`PqEvent::EncryptedMessage`]).
    pub fn pq_events_subscribe(&self) -> broadcast::Receiver<PqEvent> {
        self.pq_event_tx.subscribe()
    }

    /// Returns the number of peers currently banned in the Swarm `block_list`.
    pub fn banned_peers_count(&self) -> usize {
        self.banned_peers.load(Ordering::Relaxed)
    }

    /// Returns the number of peers currently indexed in the Kademlia DHT routing table.
    pub fn kademlia_routing_peers_count(&self) -> usize {
        self.kademlia_routing_peers.load(Ordering::Relaxed)
    }

    /// Returns the cumulative number of inbound connections actively denied by `block_list`.
    pub fn denied_connections_count(&self) -> usize {
        self.denied_connections.load(Ordering::Relaxed)
    }

    /// Returns the current number of unique connected peers.
    pub fn connected_peers_count(&self) -> usize {
        self.active_peers.load(Ordering::Relaxed)
    }

    /// Returns the number of connected peers subscribed to both Eleva Gossipsub topics
    /// (`/eleva/v1/txs` and `/eleva/v1/consensus`).
    pub fn gossip_ready_peers_count(&self) -> usize {
        self.gossip_ready_peers.load(Ordering::Relaxed)
    }

    /// Returns the shared atomic peer counter (directly compatible with `RpcService::active_peers_handle`).
    pub fn active_peers_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.active_peers)
    }

    /// Publishes a canonical ECBE signed [`Transaction`] to `/eleva/v1/txs`.
    ///
    /// Never waits: if the transaction queue is full the transaction is dropped and
    /// [`NetworkError::QueueFull`] is returned, so transaction load cannot block the caller.
    pub async fn broadcast_tx(&self, tx: Transaction) -> Result<(), NetworkError> {
        self.try_send_tx_cmd(P2pCommand::BroadcastTx(tx))
    }

    /// Publishes a canonical ECBE [`ConsensusMessage`] to `/eleva/v1/consensus`.
    pub async fn broadcast_consensus(&self, message: ConsensusMessage) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::BroadcastConsensus(message)).await
    }

    /// Initiates an outbound dial to `addr` (supports `/ip4`, `/ip6`, `/tcp`, `/udp/.../quic-v1`,
    /// as well as `/dns4` and `/dns` hostnames resolved via Tokio).
    pub async fn dial(&self, addr: Multiaddr) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::Dial(addr)).await
    }

    /// Sends a canonical [`SyncRequest`] to `peer` over `/eleva/v1/sync/1.0.0`.
    pub async fn request_sync(
        &self,
        peer: PeerId,
        request: SyncRequest,
    ) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::RequestSync { peer, request })
            .await
    }

    /// Sends a canonical [`SyncResponse`] on an inbound [`ResponseChannel`].
    pub async fn respond_sync(
        &self,
        channel: ResponseChannel<SyncResponse>,
        response: SyncResponse,
    ) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::RespondSync { channel, response })
            .await
    }

    /// Closes all connections to `peer`.
    pub async fn disconnect(&self, peer: PeerId) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::DisconnectPeer(peer)).await
    }

    /// Reports the validation result for a received consensus gossip message (priority channel).
    pub async fn report_validation(
        &self,
        message_id: MessageId,
        source: PeerId,
        acceptance: MessageAcceptance,
    ) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::ReportValidation {
            message_id,
            source,
            acceptance,
        })
        .await
    }

    /// Reports the validation result for a received transaction gossip message. Never waits
    /// (uses the transaction channel; a dropped report just means the message is not forwarded).
    pub fn report_tx_validation(
        &self,
        message_id: MessageId,
        source: PeerId,
        acceptance: MessageAcceptance,
    ) -> Result<(), NetworkError> {
        self.try_send_tx_cmd(P2pCommand::ReportValidation {
            message_id,
            source,
            acceptance,
        })
    }

    /// Initiates a hybrid `ML-KEM-1024 + X25519 + ML-DSA-87` transport handshake with `peer`
    /// over `/eleva/v1/pq/1.0.0`.
    pub async fn establish_pq_session(&self, peer: PeerId) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::EstablishPqSession { peer }).await
    }

    /// Encrypts and transmits `payload` over the established hybrid PQ `AES-256-GCM` tunnel
    /// with `peer`.
    pub async fn send_pq_encrypted(
        &self,
        peer: PeerId,
        payload: Vec<u8>,
    ) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::SendPqEncrypted { peer, payload })
            .await
    }

    /// Records a misbehavior strike against `peer` (e.g., invalid ML-DSA-87 signature or
    /// equivocating payload). Once strikes reach `max_peer_strikes`, the peer is banned in
    /// `block_list`, removed from Kademlia routing, and immediately disconnected.
    pub async fn report_peer_misbehavior(
        &self,
        peer: PeerId,
        reason: impl Into<String>,
    ) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::ReportPeerMisbehavior {
            peer,
            reason: reason.into(),
        })
        .await
    }

    /// Removes `peer` from the Swarm `block_list` and clears any recorded strikes.
    pub async fn unban_peer(&self, peer: PeerId) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::UnbanPeer(peer)).await
    }

    /// Signals the background P2P Swarm task to shut down cleanly.
    pub async fn shutdown(&self) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::Shutdown).await
    }

    async fn send_cmd(&self, cmd: P2pCommand) -> Result<(), NetworkError> {
        self.cmd_tx
            .send(cmd)
            .await
            .map_err(|_| NetworkError::ChannelClosed)
    }

    fn try_send_tx_cmd(&self, cmd: P2pCommand) -> Result<(), NetworkError> {
        match self.tx_cmd_tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(NetworkError::QueueFull("transaction command")),
            Err(TrySendError::Closed(_)) => Err(NetworkError::ChannelClosed),
        }
    }
}

/// Builds and spawns Project Eleva's dual-transport (`TCP+Noise+Yamux` + `QUIC`) libp2p Swarm
/// on the active Tokio runtime, returning a clonable [`P2pHandle`] and a single event receiver
/// (priority events are forwarded ahead of transaction gossip).
pub fn spawn_p2p(config: P2pConfig) -> Result<(P2pHandle, mpsc::Receiver<P2pEvent>), NetworkError> {
    spawn_p2p_with_peers_counter(config, Arc::new(AtomicUsize::new(0)))
}

/// Same as [`spawn_p2p`], but updates a caller-supplied `active_peers` atomic counter
/// (for direct zero-glue integration with `eleva_rpc::RpcService::active_peers_handle`).
pub fn spawn_p2p_with_peers_counter(
    config: P2pConfig,
    active_peers: Arc<AtomicUsize>,
) -> Result<(P2pHandle, mpsc::Receiver<P2pEvent>), NetworkError> {
    let (handle, mut streams) = spawn_p2p_prioritized(config, active_peers)?;
    let (merged_tx, merged_rx) = mpsc::channel(MERGED_EVENT_CHANNEL_CAPACITY);
    tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                biased;
                Some(ev) = streams.priority.recv() => ev,
                Some(ev) = streams.transactions.recv() => ev,
                else => break,
            };
            if merged_tx.send(ev).await.is_err() {
                break;
            }
        }
    });
    Ok((handle, merged_rx))
}

/// Spawns the P2P Swarm and returns separate inbound queues for priority traffic and for
/// transaction gossip, so that the node can process them on different tasks.
pub fn spawn_p2p_prioritized(
    config: P2pConfig,
    active_peers: Arc<AtomicUsize>,
) -> Result<(P2pHandle, P2pEventStreams), NetworkError> {
    if config.max_peers == 0 {
        return Err(NetworkError::InvalidConfig(
            "max_peers must be greater than zero".into(),
        ));
    }
    if config.max_inbound_per_ip == 0 {
        return Err(NetworkError::InvalidConfig(
            "max_inbound_per_ip must be greater than zero".into(),
        ));
    }
    if config.max_peer_strikes == 0 {
        return Err(NetworkError::InvalidConfig(
            "max_peer_strikes must be greater than zero".into(),
        ));
    }

    let pq_identity_kp = match config.pq_identity_keypair.clone() {
        Some(kp) => kp,
        None => KeyPair::generate(SignatureAlgorithm::MlDsa87).map_err(|e| {
            NetworkError::InvalidConfig(format!("failed to generate PQ transport keypair: {e}"))
        })?,
    };
    let pq_session_manager =
        PqSessionManager::new(config.chain_id, pq_identity_kp, config.max_peers).map_err(|e| {
            NetworkError::InvalidConfig(format!("invalid PQ transport identity keypair: {e}"))
        })?;
    let local_pq_address = pq_session_manager.local_address();

    let identity = config
        .identity
        .clone()
        .unwrap_or_else(Keypair::generate_ed25519);
    let mut swarm = SwarmBuilder::with_existing_identity(identity)
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .map_err(|e| NetworkError::Transport(e.to_string()))?
        .with_quic()
        .with_behaviour(|key| {
            ElevaBehaviour::new(key, config.chain_id)
                .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })
        })
        .map_err(|e| NetworkError::Behaviour(e.to_string()))?
        .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(Duration::from_secs(60)))
        .build();

    let tx_topic = IdentTopic::new(TOPIC_TXS);
    let consensus_topic = IdentTopic::new(TOPIC_CONSENSUS);

    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&tx_topic)
        .map_err(|e| NetworkError::Subscribe {
            topic: TOPIC_TXS.to_string(),
            reason: e.to_string(),
        })?;

    swarm
        .behaviour_mut()
        .gossipsub
        .subscribe(&consensus_topic)
        .map_err(|e| NetworkError::Subscribe {
            topic: TOPIC_CONSENSUS.to_string(),
            reason: e.to_string(),
        })?;

    for addr in &config.listen_addrs {
        swarm
            .listen_on(addr.clone())
            .map_err(|e| NetworkError::Listen {
                addr: addr.to_string(),
                reason: e.to_string(),
            })?;
    }

    let local_peer_id = *swarm.local_peer_id();
    active_peers.store(0, Ordering::Relaxed);
    let gossip_ready_peers = Arc::new(AtomicUsize::new(0));
    let banned_peers = Arc::new(AtomicUsize::new(0));
    let kademlia_routing_peers = Arc::new(AtomicUsize::new(0));
    let denied_connections = Arc::new(AtomicUsize::new(0));
    let pq_sessions = Arc::new(AtomicUsize::new(0));

    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
    let (tx_cmd_tx, tx_cmd_rx) = mpsc::channel(TX_COMMAND_CHANNEL_CAPACITY);
    let (priority_tx, priority_rx) = mpsc::channel(PRIORITY_EVENT_CHANNEL_CAPACITY);
    let (tx_event_tx, tx_event_rx) = mpsc::channel(TX_EVENT_CHANNEL_CAPACITY);
    let (pq_event_tx, _) = broadcast::channel(PQ_EVENT_CHANNEL_CAPACITY);

    let handle = P2pHandle {
        local_peer_id,
        local_pq_address,
        active_peers: Arc::clone(&active_peers),
        gossip_ready_peers: Arc::clone(&gossip_ready_peers),
        banned_peers: Arc::clone(&banned_peers),
        kademlia_routing_peers: Arc::clone(&kademlia_routing_peers),
        denied_connections: Arc::clone(&denied_connections),
        pq_sessions: Arc::clone(&pq_sessions),
        pq_event_tx: pq_event_tx.clone(),
        cmd_tx,
        tx_cmd_tx,
    };

    let state = SwarmState {
        tx_topic_hash: tx_topic.hash(),
        consensus_topic_hash: consensus_topic.hash(),
        max_peers: config.max_peers,
        reserved: config.reserved_peers.iter().copied().collect(),
        inbound_limiter: InboundIpLimiter::new(config.max_inbound_per_ip),
        application_validation: config.application_validation,
        max_peer_strikes: config.max_peer_strikes,
        connected_peers: HashSet::new(),
        peer_topics: HashMap::new(),
        sync_requests: HashMap::new(),
        peer_strikes: HashMap::new(),
        active_peers,
        gossip_ready_peers,
        banned_peers,
        kademlia_routing_peers,
        denied_connections,
        pq_session_manager,
        pq_sessions,
        pq_event_tx,
        pq_outbound_requests: HashMap::new(),
        pq_in_flight_tx: HashSet::new(),
        pq_outbound_queues: HashMap::new(),
        priority_tx,
        tx_event_tx,
    };
    let bootnodes = config.bootnodes;

    tokio::spawn(async move {
        run_swarm_loop(
            swarm,
            tx_topic,
            consensus_topic,
            bootnodes,
            state,
            cmd_rx,
            tx_cmd_rx,
        )
        .await;
    });

    Ok((
        handle,
        P2pEventStreams {
            priority: priority_rx,
            transactions: tx_event_rx,
        },
    ))
}

/// Bounds simultaneous inbound connections per remote IP address.
#[derive(Debug)]
pub(crate) struct InboundIpLimiter {
    max_per_ip: usize,
    by_ip: HashMap<IpAddr, HashSet<ConnectionId>>,
}

impl InboundIpLimiter {
    pub(crate) fn new(max_per_ip: usize) -> Self {
        Self {
            max_per_ip,
            by_ip: HashMap::new(),
        }
    }

    /// Records inbound `connection` from `ip`; returns `false` (not recorded) if the IP is at
    /// its limit. Loopback addresses are never limited.
    pub(crate) fn admit(&mut self, ip: IpAddr, connection: ConnectionId) -> bool {
        if ip.is_loopback() {
            return true;
        }
        let conns = self.by_ip.entry(ip).or_default();
        if conns.len() >= self.max_per_ip && !conns.contains(&connection) {
            return false;
        }
        conns.insert(connection);
        true
    }

    pub(crate) fn release(&mut self, ip: IpAddr, connection: ConnectionId) {
        if let Some(conns) = self.by_ip.get_mut(&ip) {
            conns.remove(&connection);
            if conns.is_empty() {
                self.by_ip.remove(&ip);
            }
        }
    }
}

/// Whether a newly connected `peer` may stay connected: reserved peers always; others only
/// while fewer than `max_peers` non-reserved peers are connected.
pub(crate) fn admit_peer(
    peer: &PeerId,
    connected: &HashSet<PeerId>,
    reserved: &HashSet<PeerId>,
    max_peers: usize,
) -> bool {
    if reserved.contains(peer) || connected.contains(peer) {
        return true;
    }
    let non_reserved = connected.iter().filter(|p| !reserved.contains(p)).count();
    non_reserved < max_peers
}

/// Returns the IP address of a `/ip4` or `/ip6` multiaddr.
fn ip_of(addr: &Multiaddr) -> Option<IpAddr> {
    addr.iter().find_map(|p| match p {
        Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(IpAddr::V6(ip)),
        _ => None,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PqOutboundKind {
    Handshake,
    EncryptedFrame,
}

/// Mutable state of the swarm loop.
struct SwarmState {
    tx_topic_hash: TopicHash,
    consensus_topic_hash: TopicHash,
    max_peers: usize,
    reserved: HashSet<PeerId>,
    inbound_limiter: InboundIpLimiter,
    application_validation: bool,
    max_peer_strikes: u32,
    connected_peers: HashSet<PeerId>,
    peer_topics: HashMap<PeerId, HashSet<TopicHash>>,
    sync_requests: HashMap<OutboundRequestId, SyncRequest>,
    peer_strikes: HashMap<PeerId, u32>,
    active_peers: Arc<AtomicUsize>,
    gossip_ready_peers: Arc<AtomicUsize>,
    banned_peers: Arc<AtomicUsize>,
    kademlia_routing_peers: Arc<AtomicUsize>,
    denied_connections: Arc<AtomicUsize>,
    pq_session_manager: PqSessionManager,
    pq_sessions: Arc<AtomicUsize>,
    pq_event_tx: broadcast::Sender<PqEvent>,
    pq_outbound_requests: HashMap<OutboundRequestId, (PeerId, PqOutboundKind)>,
    pq_in_flight_tx: HashSet<PeerId>,
    pq_outbound_queues: HashMap<PeerId, VecDeque<Vec<u8>>>,
    priority_tx: mpsc::Sender<P2pEvent>,
    tx_event_tx: mpsc::Sender<P2pEvent>,
}

impl SwarmState {
    /// Queues a priority event; `false` if the event receiver is gone (stop the swarm task).
    fn emit_priority(&self, event: P2pEvent) -> bool {
        emit_event(&self.priority_tx, event).is_ok()
    }

    fn emit_pq(&self, event: PqEvent) {
        let _ = self.pq_event_tx.send(event);
    }

    fn refresh_pq_session_count(&self) {
        self.pq_sessions
            .store(self.pq_session_manager.session_count(), Ordering::Relaxed);
    }

    fn clear_peer_pq_state(&mut self, peer: &PeerId) {
        self.pq_session_manager.remove_peer(peer);
        self.pq_in_flight_tx.remove(peer);
        self.pq_outbound_queues.remove(peer);
        self.pq_outbound_requests.retain(|_, (p, _)| p != peer);
        self.refresh_pq_session_count();
    }

    fn establish_pq_session(&mut self, swarm: &mut Swarm<ElevaBehaviour>, peer: PeerId) {
        if peer == *swarm.local_peer_id() {
            warn!(%peer, "refusing PQ handshake with local PeerId");
            return;
        }
        if swarm.behaviour().block_list.blocked_peers().contains(&peer) {
            debug!(%peer, "refusing PQ handshake with blocked peer");
            return;
        }
        let init = match self.pq_session_manager.initiate_handshake(peer) {
            Ok(init) => init,
            Err(err) => {
                warn!(%peer, %err, "failed to initiate hybrid PQ handshake");
                return;
            }
        };
        let raw = match init.to_bytes() {
            Ok(bytes) => bytes,
            Err(err) => {
                self.pq_session_manager.clear_pending(&peer);
                warn!(%peer, %err, "failed to serialize PQ handshake init");
                return;
            }
        };
        let req_id = swarm
            .behaviour_mut()
            .pq_transport
            .send_request(&peer, PqTransportRequest::HandshakeInit(raw));
        self.pq_outbound_requests
            .insert(req_id, (peer, PqOutboundKind::Handshake));
        debug!(%peer, %req_id, "dispatched hybrid PQ handshake init");
    }

    fn enqueue_or_send_pq_encrypted(
        &mut self,
        swarm: &mut Swarm<ElevaBehaviour>,
        peer: PeerId,
        payload: Vec<u8>,
    ) {
        if !self.pq_session_manager.has_session(&peer) {
            warn!(%peer, "dropping outbound PQ encrypted payload: no active PQ session");
            return;
        }
        if self.pq_in_flight_tx.contains(&peer) {
            let queue = self.pq_outbound_queues.entry(peer).or_default();
            if queue.len() >= MAX_QUEUED_PQ_FRAMES_PER_PEER {
                warn!(%peer, "dropping outbound PQ encrypted payload: per-peer queue full");
                return;
            }
            queue.push_back(payload);
            return;
        }
        self.dispatch_pq_encrypted(swarm, peer, &payload);
    }

    fn dispatch_pq_encrypted(
        &mut self,
        swarm: &mut Swarm<ElevaBehaviour>,
        peer: PeerId,
        payload: &[u8],
    ) {
        let frame = match self.pq_session_manager.encrypt_for(&peer, payload) {
            Ok(frame) => frame,
            Err(err) => {
                warn!(%peer, %err, "failed to encrypt outbound PQ transport payload");
                return;
            }
        };
        let req_id = swarm.behaviour_mut().pq_transport.send_request(
            &peer,
            PqTransportRequest::EncryptedFrame {
                session_id: frame.session_id,
                seq: frame.seq,
                ciphertext: frame.ciphertext,
            },
        );
        self.pq_in_flight_tx.insert(peer);
        self.pq_outbound_requests
            .insert(req_id, (peer, PqOutboundKind::EncryptedFrame));
        trace!(%peer, %req_id, seq = frame.seq, "dispatched PQ encrypted transport frame");
    }

    fn flush_next_pq_encrypted(&mut self, swarm: &mut Swarm<ElevaBehaviour>, peer: PeerId) {
        self.pq_in_flight_tx.remove(&peer);
        let next = self
            .pq_outbound_queues
            .get_mut(&peer)
            .and_then(VecDeque::pop_front);
        if self
            .pq_outbound_queues
            .get(&peer)
            .is_some_and(VecDeque::is_empty)
        {
            self.pq_outbound_queues.remove(&peer);
        }
        if let Some(payload) = next
            && self.pq_session_manager.has_session(&peer)
        {
            self.dispatch_pq_encrypted(swarm, peer, &payload);
        }
    }

    fn refresh_kademlia_routing_count(&self, swarm: &mut Swarm<ElevaBehaviour>) {
        let count: usize = swarm
            .behaviour_mut()
            .kademlia
            .kbuckets()
            .map(|bucket| bucket.num_entries())
            .sum();
        self.kademlia_routing_peers.store(count, Ordering::Relaxed);
    }

    /// Records a misbehavior strike against `peer`; at `max_peer_strikes` the peer is banned in
    /// `block_list`, removed from Kademlia and disconnected. Returns `false` only if the event
    /// receiver is gone.
    fn record_peer_strike(
        &mut self,
        swarm: &mut Swarm<ElevaBehaviour>,
        peer: PeerId,
        reason: String,
    ) -> bool {
        if peer == *swarm.local_peer_id() {
            warn!(%peer, %reason, "ignoring misbehavior strike targeting local PeerId");
            return true;
        }

        if swarm.behaviour().block_list.blocked_peers().contains(&peer) {
            let _ = swarm.disconnect_peer_id(peer);
            return true;
        }

        // Prevent Sybil memory exhaustion from disconnected ephemeral peers.
        let strike_cap = self.max_peers.max(MAX_TRACKED_STRIKE_PEERS);
        if !self.peer_strikes.contains_key(&peer) && self.peer_strikes.len() >= strike_cap {
            self.peer_strikes
                .retain(|tracked_peer, _| self.connected_peers.contains(tracked_peer));
        }

        let strikes = self.peer_strikes.entry(peer).or_insert(0);
        *strikes = strikes.saturating_add(1);
        let current_strikes = *strikes;

        warn!(
            %peer,
            strikes = current_strikes,
            max_peer_strikes = self.max_peer_strikes,
            %reason,
            "recorded peer misbehavior strike"
        );

        if current_strikes >= self.max_peer_strikes {
            self.peer_strikes.remove(&peer);
            self.clear_peer_pq_state(&peer);
            let newly_banned = swarm.behaviour_mut().block_list.block_peer(peer);
            swarm.behaviour_mut().kademlia.remove_peer(&peer);
            let _ = swarm.disconnect_peer_id(peer);

            let banned_total = swarm.behaviour().block_list.blocked_peers().len();
            self.banned_peers.store(banned_total, Ordering::Relaxed);
            self.refresh_kademlia_routing_count(swarm);

            if newly_banned {
                warn!(
                    %peer,
                    strikes = current_strikes,
                    banned_total,
                    %reason,
                    "peer reached strike limit; banned and disconnected"
                );
                return self.emit_priority(P2pEvent::PeerBanned { peer, reason });
            }
        }

        true
    }

    fn unban_peer(&mut self, swarm: &mut Swarm<ElevaBehaviour>, peer: PeerId) {
        let removed = swarm.behaviour_mut().block_list.unblock_peer(peer);
        self.peer_strikes.remove(&peer);
        let banned_total = swarm.behaviour().block_list.blocked_peers().len();
        self.banned_peers.store(banned_total, Ordering::Relaxed);
        if removed {
            info!(%peer, banned_total, "unbanned P2P peer");
        } else {
            debug!(%peer, "unban requested for peer not in block_list");
        }
    }

    fn handle_pq_transport_event(
        &mut self,
        swarm: &mut Swarm<ElevaBehaviour>,
        pq_ev: request_response::Event<PqTransportRequest, PqTransportResponse>,
    ) -> bool {
        match pq_ev {
            request_response::Event::Message { peer, message, .. } => {
                if swarm.behaviour().block_list.blocked_peers().contains(&peer) {
                    debug!(%peer, "ignoring PQ transport message from blocked peer");
                    return true;
                }
                match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => match request {
                        PqTransportRequest::HandshakeInit(raw) => {
                            let res = if raw.len() > MAX_PQ_HANDSHAKE_FRAME_BYTES {
                                Err(format!("oversized PQ handshake init ({} bytes)", raw.len()))
                            } else {
                                PqHandshakeInit::from_bytes(&raw)
                                    .map_err(|e| format!("malformed PQ handshake init: {e}"))
                                    .and_then(|init| {
                                        self.pq_session_manager
                                            .handle_handshake_init(peer, &init)
                                            .map_err(|e| {
                                                format!("PQ handshake init verification failed: {e}")
                                            })
                                    })
                                    .and_then(|(resp, peer_address, session_id)| {
                                        resp.to_bytes()
                                            .map(|bytes| (bytes, peer_address, session_id))
                                            .map_err(|e| {
                                                format!("PQ handshake response encode failed: {e}")
                                            })
                                    })
                            };
                            match res {
                                Ok((resp_bytes, peer_address, session_id)) => {
                                    self.pq_in_flight_tx.remove(&peer);
                                    self.pq_outbound_queues.remove(&peer);
                                    self.refresh_pq_session_count();
                                    let _ = swarm.behaviour_mut().pq_transport.send_response(
                                        channel,
                                        PqTransportResponse::HandshakeResponse(resp_bytes),
                                    );
                                    info!(
                                        %peer,
                                        %peer_address,
                                        %session_id,
                                        active_pq_sessions = self.pq_session_manager.session_count(),
                                        "hybrid PQ transport session established (responder)"
                                    );
                                    self.emit_pq(PqEvent::SessionEstablished {
                                        peer,
                                        peer_address,
                                        session_id,
                                    });
                                    true
                                }
                                Err(reason) => {
                                    let _ = swarm.behaviour_mut().pq_transport.send_response(
                                        channel,
                                        PqTransportResponse::Error("PQ handshake rejected".into()),
                                    );
                                    self.record_peer_strike(swarm, peer, reason)
                                }
                            }
                        }
                        PqTransportRequest::EncryptedFrame {
                            session_id,
                            seq,
                            ciphertext,
                        } => {
                            let frame = PqEncryptedFrame {
                                session_id,
                                seq,
                                ciphertext,
                            };
                            match self.pq_session_manager.decrypt_from(&peer, &frame) {
                                Ok(payload) => {
                                    let _ = swarm.behaviour_mut().pq_transport.send_response(
                                        channel,
                                        PqTransportResponse::Ack { session_id, seq },
                                    );
                                    self.emit_pq(PqEvent::EncryptedMessage {
                                        from: peer,
                                        session_id,
                                        payload,
                                    });
                                    true
                                }
                                Err(err) => {
                                    let _ = swarm.behaviour_mut().pq_transport.send_response(
                                        channel,
                                        PqTransportResponse::Error(
                                            "PQ encrypted frame rejected".into(),
                                        ),
                                    );
                                    self.record_peer_strike(
                                        swarm,
                                        peer,
                                        format!("invalid PQ encrypted frame: {err}"),
                                    )
                                }
                            }
                        }
                    },
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        let tracked = self.pq_outbound_requests.remove(&request_id);
                        match response {
                            PqTransportResponse::HandshakeResponse(raw) => {
                                let res = if raw.len() > MAX_PQ_HANDSHAKE_FRAME_BYTES {
                                    Err(format!(
                                        "oversized PQ handshake response ({} bytes)",
                                        raw.len()
                                    ))
                                } else {
                                    PqHandshakeResponse::from_bytes(&raw)
                                        .map_err(|e| format!("malformed PQ handshake response: {e}"))
                                        .and_then(|resp| {
                                            self.pq_session_manager
                                                .handle_handshake_response(peer, &resp)
                                                .map_err(|e| {
                                                    format!(
                                                        "PQ handshake response verification failed: {e}"
                                                    )
                                                })
                                        })
                                };
                                match res {
                                    Ok((peer_address, session_id)) => {
                                        self.pq_in_flight_tx.remove(&peer);
                                        self.pq_outbound_queues.remove(&peer);
                                        self.refresh_pq_session_count();
                                        info!(
                                            %peer,
                                            %peer_address,
                                            %session_id,
                                            active_pq_sessions = self.pq_session_manager.session_count(),
                                            "hybrid PQ transport session established (initiator)"
                                        );
                                        self.emit_pq(PqEvent::SessionEstablished {
                                            peer,
                                            peer_address,
                                            session_id,
                                        });
                                        true
                                    }
                                    Err(reason) => self.record_peer_strike(swarm, peer, reason),
                                }
                            }
                            PqTransportResponse::Ack { .. } => {
                                self.flush_next_pq_encrypted(swarm, peer);
                                true
                            }
                            PqTransportResponse::EncryptedFrame {
                                session_id,
                                seq,
                                ciphertext,
                            } => {
                                let frame = PqEncryptedFrame {
                                    session_id,
                                    seq,
                                    ciphertext,
                                };
                                match self.pq_session_manager.decrypt_from(&peer, &frame) {
                                    Ok(payload) => {
                                        self.emit_pq(PqEvent::EncryptedMessage {
                                            from: peer,
                                            session_id,
                                            payload,
                                        });
                                        self.flush_next_pq_encrypted(swarm, peer);
                                        true
                                    }
                                    Err(err) => {
                                        self.flush_next_pq_encrypted(swarm, peer);
                                        self.record_peer_strike(
                                            swarm,
                                            peer,
                                            format!("invalid PQ encrypted response frame: {err}"),
                                        )
                                    }
                                }
                            }
                            PqTransportResponse::Error(msg) => {
                                warn!(%peer, %msg, "remote peer rejected PQ transport request");
                                if matches!(tracked, Some((_, PqOutboundKind::Handshake))) {
                                    self.pq_session_manager.clear_pending(&peer);
                                }
                                if matches!(tracked, Some((_, PqOutboundKind::EncryptedFrame))) {
                                    self.flush_next_pq_encrypted(swarm, peer);
                                }
                                true
                            }
                        }
                    }
                }
            }
            request_response::Event::OutboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                let tracked = self.pq_outbound_requests.remove(&request_id);
                warn!(%peer, %request_id, %error, "outbound PQ transport request failed");
                if matches!(tracked, Some((_, PqOutboundKind::Handshake))) {
                    self.pq_session_manager.clear_pending(&peer);
                }
                if matches!(tracked, Some((_, PqOutboundKind::EncryptedFrame))) {
                    self.flush_next_pq_encrypted(swarm, peer);
                }
                true
            }
            request_response::Event::InboundFailure {
                peer,
                request_id,
                error,
                ..
            } => {
                if matches!(&error, InboundFailure::Io(io_err) if io_err.kind() == io::ErrorKind::InvalidData)
                {
                    return self.record_peer_strike(
                        swarm,
                        peer,
                        format!("malformed PQ transport wire frame: {error}"),
                    );
                }
                warn!(%peer, %request_id, %error, "inbound PQ transport request failed");
                true
            }
            request_response::Event::ResponseSent {
                peer, request_id, ..
            } => {
                trace!(%peer, %request_id, "PQ transport response transmitted");
                true
            }
        }
    }

    fn handle_kademlia_event(&mut self, swarm: &mut Swarm<ElevaBehaviour>, kad_ev: kad::Event) {
        match kad_ev {
            kad::Event::RoutingUpdated {
                peer,
                is_new_peer,
                addresses,
                old_peer,
                ..
            } => {
                debug!(
                    %peer,
                    is_new_peer,
                    addr_count = addresses.len(),
                    ?old_peer,
                    "Kademlia routing table updated"
                );
                self.refresh_kademlia_routing_count(swarm);
            }
            kad::Event::OutboundQueryProgressed {
                id, result, step, ..
            } => {
                trace!(?id, ?result, ?step, "Kademlia outbound query progressed");
            }
            kad::Event::InboundRequest { request } => {
                trace!(?request, "Kademlia inbound request handled");
            }
            kad::Event::UnroutablePeer { peer } => {
                trace!(%peer, "Kademlia peer has no known listen address yet");
            }
            kad::Event::RoutablePeer { peer, address } => {
                trace!(%peer, %address, "Kademlia routable peer discovered");
            }
            kad::Event::PendingRoutablePeer { peer, address } => {
                trace!(%peer, %address, "Kademlia peer pending routing insertion");
            }
            kad::Event::ModeChanged { new_mode } => {
                debug!(?new_mode, "Kademlia mode changed");
            }
        }
    }
}

/// Outcome of handling one command.
enum CommandOutcome {
    Continue,
    Shutdown,
}

async fn handle_command(
    swarm: &mut Swarm<ElevaBehaviour>,
    state: &mut SwarmState,
    tx_topic: &IdentTopic,
    consensus_topic: &IdentTopic,
    cmd: P2pCommand,
) -> CommandOutcome {
    match cmd {
        P2pCommand::BroadcastTx(tx) => {
            publish_canonical(swarm, tx_topic.clone(), &tx, "transaction");
        }
        P2pCommand::BroadcastConsensus(msg) => {
            publish_canonical(swarm, consensus_topic.clone(), &msg, "consensus");
        }
        P2pCommand::Dial(addr) => {
            dial_addr(swarm, &addr).await;
        }
        P2pCommand::RequestSync { peer, request } => {
            let req_id = swarm
                .behaviour_mut()
                .sync
                .send_request(&peer, request.clone());
            if state.sync_requests.len() < MAX_TRACKED_SYNC_REQUESTS {
                state.sync_requests.insert(req_id, request);
            }
            trace!(%peer, %req_id, "dispatched outbound sync request");
        }
        P2pCommand::DisconnectPeer(peer) => {
            let _ = swarm.disconnect_peer_id(peer);
        }
        P2pCommand::RespondSync { channel, response } => {
            if swarm
                .behaviour_mut()
                .sync
                .send_response(channel, response)
                .is_err()
            {
                warn!("failed to send sync response: response channel closed or timed out");
            }
        }
        P2pCommand::ReportValidation {
            message_id,
            source,
            acceptance,
        } => {
            swarm
                .behaviour_mut()
                .gossipsub
                .report_message_validation_result(&message_id, &source, acceptance);
        }
        P2pCommand::EstablishPqSession { peer } => {
            state.establish_pq_session(swarm, peer);
        }
        P2pCommand::SendPqEncrypted { peer, payload } => {
            state.enqueue_or_send_pq_encrypted(swarm, peer, payload);
        }
        P2pCommand::ReportPeerMisbehavior { peer, reason } => {
            if !state.record_peer_strike(swarm, peer, reason) {
                return CommandOutcome::Shutdown;
            }
        }
        P2pCommand::UnbanPeer(peer) => {
            state.unban_peer(swarm, peer);
        }
        P2pCommand::Shutdown => {
            info!(peer_id = %swarm.local_peer_id(), "shutting down Eleva P2P swarm");
            return CommandOutcome::Shutdown;
        }
    }
    CommandOutcome::Continue
}

async fn run_swarm_loop(
    mut swarm: Swarm<ElevaBehaviour>,
    tx_topic: IdentTopic,
    consensus_topic: IdentTopic,
    bootnodes: Vec<Multiaddr>,
    mut state: SwarmState,
    mut cmd_rx: mpsc::Receiver<P2pCommand>,
    mut tx_cmd_rx: mpsc::Receiver<P2pCommand>,
) {
    // Bootnode identities: taken from a `/p2p/<id>` suffix if configured, otherwise learned from
    // the first outbound connection established to the dialed address. Bootnodes are reserved.
    let mut bootnode_peers: Vec<Option<PeerId>> = bootnodes.iter().map(peer_id_of).collect();
    state
        .reserved
        .extend(bootnode_peers.iter().flatten().copied());
    let mut bootnode_dial_addrs: HashMap<Multiaddr, usize> = HashMap::new();

    // Initiate initial dials to any configured bootnodes.
    for (idx, addr) in bootnodes.iter().enumerate() {
        let resolved = dial_addr(&mut swarm, addr).await;
        bootnode_dial_addrs.insert(strip_p2p(&resolved), idx);
    }

    let mut retry_ticker = tokio::time::interval(BOOTNODE_RETRY_INTERVAL);
    retry_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick since we already dialed bootnodes above.
    retry_ticker.tick().await;
    let mut redial_ticker = tokio::time::interval(BOOTNODE_REDIAL_INTERVAL);
    redial_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    redial_ticker.tick().await;

    let mut tx_commands_open = true;
    loop {
        // `biased`: priority commands first, then network events, then transaction commands.
        tokio::select! {
            biased;
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    debug!("all P2P handles dropped; exiting swarm loop");
                    break;
                };
                if let CommandOutcome::Shutdown =
                    handle_command(&mut swarm, &mut state, &tx_topic, &consensus_topic, cmd).await
                {
                    break;
                }
            }
            swarm_event = swarm.select_next_some() => {
                if let SwarmEvent::ConnectionEstablished {
                    peer_id,
                    endpoint: ConnectedPoint::Dialer { address, .. },
                    ..
                } = &swarm_event
                    && let Some(&idx) = bootnode_dial_addrs.get(&strip_p2p(address))
                    && bootnode_peers[idx].is_none()
                {
                    bootnode_peers[idx] = Some(*peer_id);
                    state.reserved.insert(*peer_id);
                }
                if !handle_swarm_event(&mut swarm, swarm_event, &mut state) {
                    break;
                }
            }
            maybe_tx_cmd = tx_cmd_rx.recv(), if tx_commands_open => {
                match maybe_tx_cmd {
                    Some(cmd) => {
                        if let CommandOutcome::Shutdown =
                            handle_command(&mut swarm, &mut state, &tx_topic, &consensus_topic, cmd).await
                        {
                            break;
                        }
                    }
                    None => tx_commands_open = false,
                }
            }
            _ = retry_ticker.tick(), if !bootnodes.is_empty() => {
                if state.connected_peers.is_empty() {
                    for (idx, addr) in bootnodes.iter().enumerate() {
                        let resolved = dial_addr(&mut swarm, addr).await;
                        bootnode_dial_addrs.insert(strip_p2p(&resolved), idx);
                    }
                }
            }
            _ = redial_ticker.tick(), if !bootnodes.is_empty() => {
                for idx in bootnodes_needing_redial(&bootnode_peers, &state.connected_peers) {
                    let resolved = dial_addr(&mut swarm, &bootnodes[idx]).await;
                    bootnode_dial_addrs.insert(strip_p2p(&resolved), idx);
                }
            }
        }
    }

    state.active_peers.store(0, Ordering::Relaxed);
    state.gossip_ready_peers.store(0, Ordering::Relaxed);
    state.kademlia_routing_peers.store(0, Ordering::Relaxed);
    state.pq_sessions.store(0, Ordering::Relaxed);
}

/// Reports `acceptance` for a gossip message directly from the swarm task.
fn report(
    swarm: &mut Swarm<ElevaBehaviour>,
    message_id: &MessageId,
    source: &PeerId,
    acceptance: MessageAcceptance,
) {
    swarm
        .behaviour_mut()
        .gossipsub
        .report_message_validation_result(message_id, source, acceptance);
}

fn handle_swarm_event(
    swarm: &mut Swarm<ElevaBehaviour>,
    event: SwarmEvent<ElevaBehaviourEvent>,
    state: &mut SwarmState,
) -> bool {
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            info!(%address, peer_id = %swarm.local_peer_id(), "P2P listener bound");
            emit_event(&state.priority_tx, P2pEvent::ListeningOn(address)).is_ok()
        }
        SwarmEvent::ConnectionEstablished {
            peer_id,
            connection_id,
            endpoint,
            ..
        } => {
            let reserved = state.reserved.contains(&peer_id);
            if let ConnectedPoint::Listener { send_back_addr, .. } = &endpoint
                && !reserved
                && let Some(ip) = ip_of(send_back_addr)
                && !state.inbound_limiter.admit(ip, connection_id)
            {
                warn!(%peer_id, %ip, "rejecting inbound connection above the per-IP limit");
                swarm.close_connection(connection_id);
                return true;
            }
            if !admit_peer(
                &peer_id,
                &state.connected_peers,
                &state.reserved,
                state.max_peers,
            ) {
                warn!(%peer_id, max_peers = state.max_peers, "rejecting connection above max_peers cap");
                let _ = swarm.disconnect_peer_id(peer_id);
                return true;
            }
            if state.connected_peers.insert(peer_id) {
                state
                    .active_peers
                    .store(state.connected_peers.len(), Ordering::Relaxed);
                info!(%peer_id, active = state.connected_peers.len(), reserved, "P2P peer connected");
                return emit_event(&state.priority_tx, P2pEvent::PeerConnected(peer_id)).is_ok();
            }
            true
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            connection_id,
            endpoint,
            num_established,
            ..
        } => {
            if let ConnectedPoint::Listener { send_back_addr, .. } = &endpoint
                && let Some(ip) = ip_of(send_back_addr)
            {
                state.inbound_limiter.release(ip, connection_id);
            }
            if num_established == 0 && state.connected_peers.remove(&peer_id) {
                state
                    .active_peers
                    .store(state.connected_peers.len(), Ordering::Relaxed);
                state.peer_topics.remove(&peer_id);
                state.clear_peer_pq_state(&peer_id);
                refresh_gossip_ready_count(
                    &state.peer_topics,
                    &state.tx_topic_hash,
                    &state.consensus_topic_hash,
                    &state.gossip_ready_peers,
                );
                info!(%peer_id, active = state.connected_peers.len(), "P2P peer disconnected");
                return emit_event(&state.priority_tx, P2pEvent::PeerDisconnected(peer_id)).is_ok();
            }
            true
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            debug!(?peer_id, %error, "outbound P2P dial failed");
            true
        }
        SwarmEvent::IncomingConnectionError { error, .. } => {
            if matches!(error, ListenError::Denied { .. }) {
                state.denied_connections.fetch_add(1, Ordering::Relaxed);
                warn!(%error, "denied inbound P2P connection from blocked peer");
            } else {
                debug!(%error, "inbound P2P connection error");
            }
            true
        }
        SwarmEvent::Behaviour(behaviour_event) => match behaviour_event {
            ElevaBehaviourEvent::Gossipsub(gossip_ev) => {
                handle_gossip_event(swarm, gossip_ev, state)
            }
            ElevaBehaviourEvent::Sync(sync_ev) => match sync_ev {
                request_response::Event::Message { peer, message, .. } => match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => emit_event(
                        &state.priority_tx,
                        P2pEvent::SyncRequestReceived {
                            peer,
                            request,
                            channel,
                        },
                    )
                    .is_ok(),
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        state.sync_requests.remove(&request_id);
                        emit_event(
                            &state.priority_tx,
                            P2pEvent::SyncResponseReceived { peer, response },
                        )
                        .is_ok()
                    }
                },
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => {
                    warn!(%peer, %request_id, %error, "outbound sync request failed");
                    match state.sync_requests.remove(&request_id) {
                        Some(request) => emit_event(
                            &state.priority_tx,
                            P2pEvent::SyncRequestFailed {
                                peer,
                                request,
                                error: error.to_string(),
                            },
                        )
                        .is_ok(),
                        None => true,
                    }
                }
                request_response::Event::InboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => {
                    warn!(%peer, %request_id, %error, "inbound sync request failed");
                    true
                }
                request_response::Event::ResponseSent {
                    peer, request_id, ..
                } => {
                    trace!(%peer, %request_id, "sync response transmitted");
                    true
                }
            },
            ElevaBehaviourEvent::PqTransport(pq_ev) => state.handle_pq_transport_event(swarm, pq_ev),
            ElevaBehaviourEvent::Identify(identify_ev) => {
                if let identify::Event::Received { peer_id, info, .. } = identify_ev {
                    if swarm.behaviour().block_list.blocked_peers().contains(&peer_id) {
                        debug!(%peer_id, "ignoring identify response from blocked peer");
                        return true;
                    }
                    debug!(
                        %peer_id,
                        protocol = %info.protocol_version,
                        agent = %info.agent_version,
                        addrs = info.listen_addrs.len(),
                        "identified remote peer; registering listen addresses into Kademlia"
                    );
                    for addr in info
                        .listen_addrs
                        .into_iter()
                        .take(MAX_IDENTIFY_ADDRS_PER_PEER)
                    {
                        swarm.add_peer_address(peer_id, addr.clone());
                        swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                    }
                    state.refresh_kademlia_routing_count(swarm);
                }
                true
            }
            ElevaBehaviourEvent::Ping(ping_ev) => {
                trace!(peer = %ping_ev.peer, result = ?ping_ev.result, "ping event");
                true
            }
            ElevaBehaviourEvent::Kademlia(kad_ev) => {
                state.handle_kademlia_event(swarm, kad_ev);
                true
            }
            ElevaBehaviourEvent::BlockList(never) => match never {},
        },
        _ => true,
    }
}

fn handle_gossip_event(
    swarm: &mut Swarm<ElevaBehaviour>,
    gossip_ev: gossipsub::Event,
    state: &mut SwarmState,
) -> bool {
    match gossip_ev {
        gossipsub::Event::Message {
            propagation_source,
            message_id,
            message,
        } => {
            if message.data.len() > MAX_GOSSIP_MESSAGE_BYTES {
                warn!(
                    peer = %propagation_source,
                    bytes = message.data.len(),
                    "rejecting oversized gossipsub message"
                );
                report(
                    swarm,
                    &message_id,
                    &propagation_source,
                    MessageAcceptance::Reject,
                );
                return state.record_peer_strike(
                    swarm,
                    propagation_source,
                    format!(
                        "oversized gossipsub message ({} > {MAX_GOSSIP_MESSAGE_BYTES} bytes)",
                        message.data.len()
                    ),
                );
            }
            let (event, queue, kind) = if message.topic == state.tx_topic_hash {
                match Transaction::decode_canonical(&message.data) {
                    Ok(tx) => (
                        P2pEvent::GossipTransaction {
                            from: propagation_source,
                            tx,
                            message_id: message_id.clone(),
                        },
                        &state.tx_event_tx,
                        "transaction",
                    ),
                    Err(err) => {
                        warn!(
                            peer = %propagation_source,
                            bytes = message.data.len(),
                            %err,
                            "rejecting malformed canonical transaction frame"
                        );
                        report(
                            swarm,
                            &message_id,
                            &propagation_source,
                            MessageAcceptance::Reject,
                        );
                        return state.record_peer_strike(
                            swarm,
                            propagation_source,
                            format!("malformed canonical transaction frame: {err}"),
                        );
                    }
                }
            } else if message.topic == state.consensus_topic_hash {
                match ConsensusMessage::decode_canonical(&message.data) {
                    Ok(decoded) => (
                        P2pEvent::GossipConsensus {
                            from: propagation_source,
                            message: decoded,
                            message_id: message_id.clone(),
                        },
                        &state.priority_tx,
                        "consensus",
                    ),
                    Err(err) => {
                        warn!(
                            peer = %propagation_source,
                            bytes = message.data.len(),
                            %err,
                            "rejecting malformed canonical consensus frame"
                        );
                        report(
                            swarm,
                            &message_id,
                            &propagation_source,
                            MessageAcceptance::Reject,
                        );
                        return state.record_peer_strike(
                            swarm,
                            propagation_source,
                            format!("malformed canonical consensus frame: {err}"),
                        );
                    }
                }
            } else {
                debug!(
                    peer = %propagation_source,
                    topic = %message.topic,
                    "ignoring gossipsub message on unsubscribed topic"
                );
                report(
                    swarm,
                    &message_id,
                    &propagation_source,
                    MessageAcceptance::Ignore,
                );
                return true;
            };
            match emit_event(queue, event) {
                Ok(true) => {
                    if !state.application_validation {
                        report(
                            swarm,
                            &message_id,
                            &propagation_source,
                            MessageAcceptance::Accept,
                        );
                    }
                    true
                }
                Ok(false) => {
                    // Queue full: the node will never see it, so do not keep it for validation.
                    debug!(kind, "inbound queue full; ignoring gossip message");
                    report(
                        swarm,
                        &message_id,
                        &propagation_source,
                        MessageAcceptance::Ignore,
                    );
                    true
                }
                Err(()) if kind == "transaction" => {
                    // The node does not consume transaction gossip; keep serving consensus.
                    report(
                        swarm,
                        &message_id,
                        &propagation_source,
                        MessageAcceptance::Ignore,
                    );
                    true
                }
                Err(()) => false,
            }
        }
        gossipsub::Event::Subscribed { peer_id, topic } => {
            state.peer_topics.entry(peer_id).or_default().insert(topic);
            refresh_gossip_ready_count(
                &state.peer_topics,
                &state.tx_topic_hash,
                &state.consensus_topic_hash,
                &state.gossip_ready_peers,
            );
            trace!(%peer_id, "remote peer subscribed to gossipsub topic");
            true
        }
        gossipsub::Event::Unsubscribed { peer_id, topic } => {
            if let Some(topics) = state.peer_topics.get_mut(&peer_id) {
                topics.remove(&topic);
            }
            refresh_gossip_ready_count(
                &state.peer_topics,
                &state.tx_topic_hash,
                &state.consensus_topic_hash,
                &state.gossip_ready_peers,
            );
            true
        }
        gossipsub::Event::GossipsubNotSupported { peer_id } => {
            debug!(%peer_id, "remote peer does not support gossipsub");
            true
        }
        gossipsub::Event::SlowPeer { peer_id, .. } => {
            debug!(%peer_id, "slow gossipsub peer detected");
            true
        }
    }
}

fn publish_canonical<T: CanonicalCodec>(
    swarm: &mut Swarm<ElevaBehaviour>,
    topic: IdentTopic,
    payload: &T,
    label: &str,
) {
    let encoded = match payload.encode_canonical() {
        Ok(bytes) => bytes,
        Err(err) => {
            warn!(kind = label, %err, "failed to canonically encode outbound gossip payload");
            return;
        }
    };
    if encoded.len() > MAX_GOSSIP_MESSAGE_BYTES {
        warn!(
            kind = label,
            bytes = encoded.len(),
            max = MAX_GOSSIP_MESSAGE_BYTES,
            "refusing to publish oversized gossip payload"
        );
        return;
    }
    match swarm.behaviour_mut().gossipsub.publish(topic, encoded) {
        Ok(msg_id) => {
            trace!(kind = label, %msg_id, "published gossipsub message");
        }
        Err(gossipsub::PublishError::Duplicate) => {
            debug!(kind = label, "skipping duplicate gossipsub publication");
        }
        Err(gossipsub::PublishError::NoPeersSubscribedToTopic) => {
            debug!(
                kind = label,
                "no peers currently subscribed to gossipsub topic; skipped broadcast"
            );
        }
        Err(err) => {
            warn!(kind = label, %err, "gossipsub publish failed");
        }
    }
}

/// Queues `event` without blocking. `Ok(true)`: queued; `Ok(false)`: queue full, event dropped;
/// `Err(())`: the receiver is gone (stop the swarm task).
fn emit_event(event_tx: &mpsc::Sender<P2pEvent>, event: P2pEvent) -> Result<bool, ()> {
    match event_tx.try_send(event) {
        Ok(()) => Ok(true),
        Err(TrySendError::Closed(_)) => {
            debug!("P2P event receiver dropped; stopping swarm task");
            Err(())
        }
        Err(TrySendError::Full(_)) => {
            warn!("P2P event queue saturated; dropping inbound event to preserve swarm liveness");
            Ok(false)
        }
    }
}

fn refresh_gossip_ready_count(
    peer_topics: &HashMap<PeerId, HashSet<TopicHash>>,
    tx_topic_hash: &TopicHash,
    consensus_topic_hash: &TopicHash,
    gossip_ready_peers: &Arc<AtomicUsize>,
) {
    let ready = peer_topics
        .values()
        .filter(|topics| topics.contains(tx_topic_hash) && topics.contains(consensus_topic_hash))
        .count();
    gossip_ready_peers.store(ready, Ordering::Relaxed);
}

/// Dials `addr`, resolving `/dns`, `/dns4`, or `/dns6` hostnames via Tokio if present.
/// Returns the (resolved) address that was dialed.
async fn dial_addr(swarm: &mut Swarm<ElevaBehaviour>, addr: &Multiaddr) -> Multiaddr {
    let resolved = resolve_multiaddr_dns(addr).await;
    if let Err(err) = swarm.dial(resolved.clone()) {
        debug!(%addr, %resolved, %err, "failed to initiate P2P dial");
    }
    resolved
}

/// Returns the `/p2p/<peer id>` component of `addr`, if any.
fn peer_id_of(addr: &Multiaddr) -> Option<PeerId> {
    addr.iter().find_map(|p| match p {
        Protocol::P2p(id) => Some(id),
        _ => None,
    })
}

/// Returns `addr` without any `/p2p/<peer id>` component (for matching dialed addresses).
fn strip_p2p(addr: &Multiaddr) -> Multiaddr {
    addr.iter()
        .filter(|p| !matches!(p, Protocol::P2p(_)))
        .collect()
}

/// Indices of bootnodes that should be redialed: never identified, or identified but not
/// currently connected.
fn bootnodes_needing_redial(
    bootnode_peers: &[Option<PeerId>],
    connected: &HashSet<PeerId>,
) -> Vec<usize> {
    bootnode_peers
        .iter()
        .enumerate()
        .filter(|(_, peer)| peer.is_none_or(|p| !connected.contains(&p)))
        .map(|(idx, _)| idx)
        .collect()
}

async fn resolve_multiaddr_dns(addr: &Multiaddr) -> Multiaddr {
    let mut dns_host: Option<(String, bool, bool)> = None; // (host, want_v4, want_v6)
    let mut port: Option<u16> = None;

    for proto in addr.iter() {
        match proto {
            Protocol::Dns(h) => dns_host = Some((h.to_string(), true, true)),
            Protocol::Dns4(h) => dns_host = Some((h.to_string(), true, false)),
            Protocol::Dns6(h) => dns_host = Some((h.to_string(), false, true)),
            Protocol::Tcp(p) | Protocol::Udp(p) if port.is_none() => {
                port = Some(p);
            }
            _ => {}
        }
    }

    let Some((host, want_v4, want_v6)) = dns_host else {
        return addr.clone();
    };
    let Some(target_port) = port else {
        return addr.clone();
    };

    let Ok(addrs) = tokio::net::lookup_host((host.as_str(), target_port)).await else {
        return addr.clone();
    };

    let chosen_ip = addrs.map(|sa| sa.ip()).find(|ip| match ip {
        IpAddr::V4(_) => want_v4,
        IpAddr::V6(_) => want_v6,
    });

    let Some(ip) = chosen_ip else {
        return addr.clone();
    };

    let mut out = Multiaddr::empty();
    for proto in addr.iter() {
        match proto {
            Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => match ip {
                IpAddr::V4(v4) => out.push(Protocol::Ip4(v4)),
                IpAddr::V6(v6) => out.push(Protocol::Ip6(v6)),
            },
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootnodes_are_redialed_unless_known_and_connected() {
        let a = PeerId::random();
        let b = PeerId::random();
        let connected: HashSet<PeerId> = [a].into_iter().collect();
        // Before the fix bootnodes were only redialed with ZERO connected peers; a node holding
        // one unrelated peer stayed partitioned from its bootnodes forever.
        assert_eq!(
            bootnodes_needing_redial(&[Some(a), Some(b), None], &connected),
            vec![1, 2]
        );
        assert!(bootnodes_needing_redial(&[Some(a)], &connected).is_empty());
    }

    #[test]
    fn inbound_connections_are_limited_per_ip_except_loopback() {
        let mut limiter = InboundIpLimiter::new(2);
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        let other: IpAddr = "203.0.113.8".parse().unwrap();
        let c = |n| ConnectionId::new_unchecked(n);
        assert!(limiter.admit(ip, c(1)));
        assert!(limiter.admit(ip, c(2)));
        assert!(
            !limiter.admit(ip, c(3)),
            "third connection from one IP is refused"
        );
        assert!(limiter.admit(other, c(4)), "other IPs are unaffected");
        limiter.release(ip, c(1));
        assert!(limiter.admit(ip, c(5)), "a released slot can be reused");
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        for n in 10..20 {
            assert!(limiter.admit(lo, c(n)));
        }
        assert_eq!(ip_of(&"/ip4/203.0.113.7/tcp/1".parse().unwrap()), Some(ip));
        assert_eq!(ip_of(&"/dns4/example.com/tcp/1".parse().unwrap()), None);
    }

    #[test]
    fn reserved_peers_are_admitted_beyond_max_peers_and_do_not_use_slots() {
        let validator = PeerId::random();
        let reserved: HashSet<PeerId> = [validator].into_iter().collect();
        // max_peers (3) non-reserved peers are connected, e.g. by a connection flood.
        let mut connected: HashSet<PeerId> = (0..3).map(|_| PeerId::random()).collect();
        assert!(!admit_peer(&PeerId::random(), &connected, &reserved, 3));
        assert!(admit_peer(&validator, &connected, &reserved, 3));

        // A connected reserved peer does not consume one of the max_peers slots.
        let mut two_plus_validator: HashSet<PeerId> = (0..2).map(|_| PeerId::random()).collect();
        two_plus_validator.insert(validator);
        assert!(admit_peer(&PeerId::random(), &two_plus_validator, &reserved, 3));
        connected.insert(validator);
        assert!(!admit_peer(&PeerId::random(), &connected, &reserved, 3));
    }

    #[test]
    fn full_transaction_queue_never_blocks_or_displaces_priority_events() {
        let (pri_tx, mut pri_rx) = mpsc::channel(2);
        let (tx_tx, _tx_rx) = mpsc::channel(1);
        let msg_id = MessageId::from(vec![1u8]);
        let mk_tx = || P2pEvent::GossipTransaction {
            from: PeerId::random(),
            tx: dummy_tx(),
            message_id: msg_id.clone(),
        };
        assert_eq!(emit_event(&tx_tx, mk_tx()), Ok(true));
        // Transaction queue is full: further transaction events are dropped immediately...
        for _ in 0..100 {
            assert_eq!(emit_event(&tx_tx, mk_tx()), Ok(false));
        }
        // ...while priority (consensus/sync/peer) events still get through.
        assert_eq!(
            emit_event(&pri_tx, P2pEvent::PeerConnected(PeerId::random())),
            Ok(true)
        );
        assert!(matches!(pri_rx.try_recv(), Ok(P2pEvent::PeerConnected(_))));
    }

    fn dummy_tx() -> Transaction {
        use eleva_crypto::{Address, KeyPair, SignatureAlgorithm};
        let kp = KeyPair::from_seed(SignatureAlgorithm::MlDsa87, &[3u8; 32]).unwrap();
        let addr = Address::from_public_key(kp.public_key());
        eleva_core::UnsignedTransaction::new_transfer(
            1,
            addr,
            addr,
            1,
            eleva_core::DEFAULT_MIN_TX_FEE,
            0,
            vec![],
            SignatureAlgorithm::MlDsa87,
        )
        .unwrap()
        .sign(&kp)
        .unwrap()
    }

    #[test]
    fn p2p_suffix_is_parsed_and_stripped_for_address_matching() {
        let id = PeerId::random();
        let with: Multiaddr = format!("/ip4/10.0.0.1/tcp/9000/p2p/{id}").parse().unwrap();
        let without: Multiaddr = "/ip4/10.0.0.1/tcp/9000".parse().unwrap();
        assert_eq!(peer_id_of(&with), Some(id));
        assert_eq!(peer_id_of(&without), None);
        assert_eq!(strip_p2p(&with), without);
    }
}
