//! Asynchronous `libp2p` P2P service task, command handle, and event stream.

use crate::behaviour::{ElevaBehaviour, ElevaBehaviourEvent};
use crate::error::NetworkError;
use crate::protocol::{
    MAX_GOSSIP_MESSAGE_BYTES, SyncRequest, SyncResponse, TOPIC_CONSENSUS, TOPIC_TXS,
};
use eleva_consensus::ConsensusMessage;
use eleva_core::{CanonicalCodec, Transaction};
use futures_util::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, TopicHash};
use libp2p::identify;
use libp2p::multiaddr::Protocol;
use libp2p::core::ConnectedPoint;
use libp2p::request_response::{self, OutboundRequestId, ResponseChannel};
use libp2p::swarm::SwarmEvent;
use libp2p::{Multiaddr, PeerId, Swarm, SwarmBuilder};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tracing::{debug, info, trace, warn};

/// Default maximum unique peers permitted simultaneously.
pub const DEFAULT_MAX_PEERS: usize = 50;

/// Capacity of the inbound command channel from local node code to the Swarm loop.
const COMMAND_CHANNEL_CAPACITY: usize = 1024;

/// Capacity of the outbound event channel from the Swarm loop to the local node runtime.
const EVENT_CHANNEL_CAPACITY: usize = 4096;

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
    pub max_peers: usize,
}

impl P2pConfig {
    /// Creates a new configuration for `chain_id` with [`DEFAULT_MAX_PEERS`].
    pub fn new(chain_id: u64, listen_addrs: Vec<Multiaddr>, bootnodes: Vec<Multiaddr>) -> Self {
        Self {
            listen_addrs,
            bootnodes,
            chain_id,
            max_peers: DEFAULT_MAX_PEERS,
        }
    }
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            listen_addrs: Vec::new(),
            bootnodes: Vec::new(),
            chain_id: eleva_crypto::Network::Testnet.chain_id(),
            max_peers: DEFAULT_MAX_PEERS,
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
    Shutdown,
}

/// Events emitted by the P2P Swarm task to the local node runtime.
#[derive(Debug)]
pub enum P2pEvent {
    ListeningOn(Multiaddr),
    PeerConnected(PeerId),
    PeerDisconnected(PeerId),
    GossipTransaction {
        from: PeerId,
        tx: Transaction,
    },
    GossipConsensus {
        from: PeerId,
        message: ConsensusMessage,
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

/// Thread-safe, clonable control handle to a running Project Eleva P2P Swarm task.
#[derive(Clone, Debug)]
pub struct P2pHandle {
    local_peer_id: PeerId,
    active_peers: Arc<AtomicUsize>,
    gossip_ready_peers: Arc<AtomicUsize>,
    cmd_tx: mpsc::Sender<P2pCommand>,
}

impl P2pHandle {
    /// Returns this node's libp2p transport [`PeerId`].
    ///
    /// Note: `PeerId` is derived from an upstream Ed25519 key and is **not** trusted for
    /// ledger or consensus authorization (all ledger objects carry ML-DSA-87 signatures).
    pub const fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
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
    pub async fn broadcast_tx(&self, tx: Transaction) -> Result<(), NetworkError> {
        self.send_cmd(P2pCommand::BroadcastTx(tx)).await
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
}

/// Builds and spawns Project Eleva's dual-transport (`TCP+Noise+Yamux` + `QUIC`) libp2p Swarm
/// on the active Tokio runtime, returning a clonable [`P2pHandle`] and event receiver.
pub fn spawn_p2p(config: P2pConfig) -> Result<(P2pHandle, mpsc::Receiver<P2pEvent>), NetworkError> {
    spawn_p2p_with_peers_counter(config, Arc::new(AtomicUsize::new(0)))
}

/// Same as [`spawn_p2p`], but updates a caller-supplied `active_peers` atomic counter
/// (for direct zero-glue integration with `eleva_rpc::RpcService::active_peers_handle`).
pub fn spawn_p2p_with_peers_counter(
    config: P2pConfig,
    active_peers: Arc<AtomicUsize>,
) -> Result<(P2pHandle, mpsc::Receiver<P2pEvent>), NetworkError> {
    if config.max_peers == 0 {
        return Err(NetworkError::InvalidConfig(
            "max_peers must be greater than zero".into(),
        ));
    }

    let mut swarm = SwarmBuilder::with_new_identity()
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

    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
    let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);

    let handle = P2pHandle {
        local_peer_id,
        active_peers: Arc::clone(&active_peers),
        gossip_ready_peers: Arc::clone(&gossip_ready_peers),
        cmd_tx,
    };

    let bootnodes = config.bootnodes;
    let max_peers = config.max_peers;

    tokio::spawn(async move {
        run_swarm_loop(
            swarm,
            tx_topic,
            consensus_topic,
            bootnodes,
            max_peers,
            active_peers,
            gossip_ready_peers,
            cmd_rx,
            event_tx,
        )
        .await;
    });

    Ok((handle, event_rx))
}

#[allow(clippy::too_many_arguments)]
async fn run_swarm_loop(
    mut swarm: Swarm<ElevaBehaviour>,
    tx_topic: IdentTopic,
    consensus_topic: IdentTopic,
    bootnodes: Vec<Multiaddr>,
    max_peers: usize,
    active_peers: Arc<AtomicUsize>,
    gossip_ready_peers: Arc<AtomicUsize>,
    mut cmd_rx: mpsc::Receiver<P2pCommand>,
    event_tx: mpsc::Sender<P2pEvent>,
) {
    let tx_topic_hash = tx_topic.hash();
    let consensus_topic_hash = consensus_topic.hash();

    let mut connected_peers: HashSet<PeerId> = HashSet::new();
    let mut peer_topics: HashMap<PeerId, HashSet<TopicHash>> = HashMap::new();
    let mut sync_requests: HashMap<OutboundRequestId, SyncRequest> = HashMap::new();

    // Bootnode identities: taken from a `/p2p/<id>` suffix if configured, otherwise learned from
    // the first outbound connection established to the dialed address.
    let mut bootnode_peers: Vec<Option<PeerId>> = bootnodes.iter().map(peer_id_of).collect();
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

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    debug!("all P2P handles dropped; exiting swarm loop");
                    break;
                };
                match cmd {
                    P2pCommand::BroadcastTx(tx) => {
                        publish_canonical(&mut swarm, tx_topic.clone(), &tx, "transaction");
                    }
                    P2pCommand::BroadcastConsensus(msg) => {
                        publish_canonical(&mut swarm, consensus_topic.clone(), &msg, "consensus");
                    }
                    P2pCommand::Dial(addr) => {
                        dial_addr(&mut swarm, &addr).await;
                    }
                    P2pCommand::RequestSync { peer, request } => {
                        let req_id = swarm
                            .behaviour_mut()
                            .sync
                            .send_request(&peer, request.clone());
                        if sync_requests.len() < MAX_TRACKED_SYNC_REQUESTS {
                            sync_requests.insert(req_id, request);
                        }
                        trace!(%peer, %req_id, "dispatched outbound sync request");
                    }
                    P2pCommand::DisconnectPeer(peer) => {
                        let _ = swarm.disconnect_peer_id(peer);
                    }
                    P2pCommand::RespondSync { channel, response } => {
                        if swarm.behaviour_mut().sync.send_response(channel, response).is_err() {
                            warn!("failed to send sync response: response channel closed or timed out");
                        }
                    }
                    P2pCommand::Shutdown => {
                        info!(peer_id = %swarm.local_peer_id(), "shutting down Eleva P2P swarm");
                        break;
                    }
                }
            }
            _ = retry_ticker.tick(), if !bootnodes.is_empty() => {
                if connected_peers.is_empty() {
                    for (idx, addr) in bootnodes.iter().enumerate() {
                        let resolved = dial_addr(&mut swarm, addr).await;
                        bootnode_dial_addrs.insert(strip_p2p(&resolved), idx);
                    }
                }
            }
            _ = redial_ticker.tick(), if !bootnodes.is_empty() => {
                for idx in bootnodes_needing_redial(&bootnode_peers, &connected_peers) {
                    let resolved = dial_addr(&mut swarm, &bootnodes[idx]).await;
                    bootnode_dial_addrs.insert(strip_p2p(&resolved), idx);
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
                }
                let keep_running = handle_swarm_event(
                    &mut swarm,
                    swarm_event,
                    &mut sync_requests,
                    &tx_topic_hash,
                    &consensus_topic_hash,
                    max_peers,
                    &mut connected_peers,
                    &mut peer_topics,
                    &active_peers,
                    &gossip_ready_peers,
                    &event_tx,
                );
                if !keep_running {
                    break;
                }
            }
        }
    }

    active_peers.store(0, Ordering::Relaxed);
    gossip_ready_peers.store(0, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn handle_swarm_event(
    swarm: &mut Swarm<ElevaBehaviour>,
    event: SwarmEvent<ElevaBehaviourEvent>,
    sync_requests: &mut HashMap<OutboundRequestId, SyncRequest>,
    tx_topic_hash: &TopicHash,
    consensus_topic_hash: &TopicHash,
    max_peers: usize,
    connected_peers: &mut HashSet<PeerId>,
    peer_topics: &mut HashMap<PeerId, HashSet<TopicHash>>,
    active_peers: &Arc<AtomicUsize>,
    gossip_ready_peers: &Arc<AtomicUsize>,
    event_tx: &mpsc::Sender<P2pEvent>,
) -> bool {
    match event {
        SwarmEvent::NewListenAddr { address, .. } => {
            info!(%address, peer_id = %swarm.local_peer_id(), "P2P listener bound");
            emit_event(event_tx, P2pEvent::ListeningOn(address))
        }
        SwarmEvent::ConnectionEstablished { peer_id, .. } => {
            if !connected_peers.contains(&peer_id) && connected_peers.len() >= max_peers {
                warn!(%peer_id, max_peers, "rejecting connection above max_peers cap");
                let _ = swarm.disconnect_peer_id(peer_id);
                return true;
            }
            if connected_peers.insert(peer_id) {
                active_peers.store(connected_peers.len(), Ordering::Relaxed);
                info!(%peer_id, active = connected_peers.len(), "P2P peer connected");
                return emit_event(event_tx, P2pEvent::PeerConnected(peer_id));
            }
            true
        }
        SwarmEvent::ConnectionClosed {
            peer_id,
            num_established,
            ..
        } => {
            if num_established == 0 && connected_peers.remove(&peer_id) {
                active_peers.store(connected_peers.len(), Ordering::Relaxed);
                peer_topics.remove(&peer_id);
                refresh_gossip_ready_count(
                    peer_topics,
                    tx_topic_hash,
                    consensus_topic_hash,
                    gossip_ready_peers,
                );
                info!(%peer_id, active = connected_peers.len(), "P2P peer disconnected");
                return emit_event(event_tx, P2pEvent::PeerDisconnected(peer_id));
            }
            true
        }
        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
            debug!(?peer_id, %error, "outbound P2P dial failed");
            true
        }
        SwarmEvent::IncomingConnectionError { error, .. } => {
            debug!(%error, "inbound P2P connection error");
            true
        }
        SwarmEvent::Behaviour(behaviour_event) => match behaviour_event {
            ElevaBehaviourEvent::Gossipsub(gossip_ev) => match gossip_ev {
                gossipsub::Event::Message {
                    propagation_source,
                    message,
                    ..
                } => {
                    if message.data.len() > MAX_GOSSIP_MESSAGE_BYTES {
                        warn!(
                            peer = %propagation_source,
                            bytes = message.data.len(),
                            "dropping oversized gossipsub message"
                        );
                        return true;
                    }
                    if &message.topic == tx_topic_hash {
                        match Transaction::decode_canonical(&message.data) {
                            Ok(tx) => {
                                return emit_event(
                                    event_tx,
                                    P2pEvent::GossipTransaction {
                                        from: propagation_source,
                                        tx,
                                    },
                                );
                            }
                            Err(err) => {
                                warn!(
                                    peer = %propagation_source,
                                    bytes = message.data.len(),
                                    %err,
                                    "dropping malformed canonical transaction frame"
                                );
                            }
                        }
                    } else if &message.topic == consensus_topic_hash {
                        match ConsensusMessage::decode_canonical(&message.data) {
                            Ok(decoded) => {
                                return emit_event(
                                    event_tx,
                                    P2pEvent::GossipConsensus {
                                        from: propagation_source,
                                        message: decoded,
                                    },
                                );
                            }
                            Err(err) => {
                                warn!(
                                    peer = %propagation_source,
                                    bytes = message.data.len(),
                                    %err,
                                    "dropping malformed canonical consensus frame"
                                );
                            }
                        }
                    } else {
                        debug!(
                            peer = %propagation_source,
                            topic = %message.topic,
                            "ignoring gossipsub message on unsubscribed topic"
                        );
                    }
                    true
                }
                gossipsub::Event::Subscribed { peer_id, topic } => {
                    peer_topics.entry(peer_id).or_default().insert(topic);
                    refresh_gossip_ready_count(
                        peer_topics,
                        tx_topic_hash,
                        consensus_topic_hash,
                        gossip_ready_peers,
                    );
                    trace!(%peer_id, "remote peer subscribed to gossipsub topic");
                    true
                }
                gossipsub::Event::Unsubscribed { peer_id, topic } => {
                    if let Some(topics) = peer_topics.get_mut(&peer_id) {
                        topics.remove(&topic);
                    }
                    refresh_gossip_ready_count(
                        peer_topics,
                        tx_topic_hash,
                        consensus_topic_hash,
                        gossip_ready_peers,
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
            },
            ElevaBehaviourEvent::Sync(sync_ev) => match sync_ev {
                request_response::Event::Message { peer, message, .. } => match message {
                    request_response::Message::Request {
                        request, channel, ..
                    } => emit_event(
                        event_tx,
                        P2pEvent::SyncRequestReceived {
                            peer,
                            request,
                            channel,
                        },
                    ),
                    request_response::Message::Response {
                        request_id,
                        response,
                    } => {
                        sync_requests.remove(&request_id);
                        emit_event(event_tx, P2pEvent::SyncResponseReceived { peer, response })
                    }
                },
                request_response::Event::OutboundFailure {
                    peer,
                    request_id,
                    error,
                    ..
                } => {
                    warn!(%peer, %request_id, %error, "outbound sync request failed");
                    match sync_requests.remove(&request_id) {
                        Some(request) => emit_event(
                            event_tx,
                            P2pEvent::SyncRequestFailed {
                                peer,
                                request,
                                error: error.to_string(),
                            },
                        ),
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
            ElevaBehaviourEvent::Identify(identify_ev) => {
                if let identify::Event::Received { peer_id, info, .. } = identify_ev {
                    debug!(
                        %peer_id,
                        protocol = %info.protocol_version,
                        agent = %info.agent_version,
                        "identified remote peer"
                    );
                    for addr in info
                        .listen_addrs
                        .into_iter()
                        .take(MAX_IDENTIFY_ADDRS_PER_PEER)
                    {
                        swarm.add_peer_address(peer_id, addr);
                    }
                }
                true
            }
            ElevaBehaviourEvent::Ping(ping_ev) => {
                trace!(peer = %ping_ev.peer, result = ?ping_ev.result, "ping event");
                true
            }
        },
        _ => true,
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

fn emit_event(event_tx: &mpsc::Sender<P2pEvent>, event: P2pEvent) -> bool {
    match event_tx.try_send(event) {
        Ok(()) => true,
        Err(TrySendError::Closed(_)) => {
            debug!("P2P event receiver dropped; stopping swarm task");
            false
        }
        Err(TrySendError::Full(_)) => {
            warn!("P2P event queue saturated; dropping inbound event to preserve swarm liveness");
            true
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
    fn p2p_suffix_is_parsed_and_stripped_for_address_matching() {
        let id = PeerId::random();
        let with: Multiaddr = format!("/ip4/10.0.0.1/tcp/9000/p2p/{id}").parse().unwrap();
        let without: Multiaddr = "/ip4/10.0.0.1/tcp/9000".parse().unwrap();
        assert_eq!(peer_id_of(&with), Some(id));
        assert_eq!(peer_id_of(&without), None);
        assert_eq!(strip_p2p(&with), without);
    }
}
