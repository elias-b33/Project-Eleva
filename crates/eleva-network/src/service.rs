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
use libp2p::kad;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, ResponseChannel};
use libp2p::swarm::{ListenError, SwarmEvent};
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

/// Default number of protocol or signature misbehavior strikes before a peer is banned.
pub const DEFAULT_MAX_PEER_STRIKES: u32 = 3;

/// Capacity of the inbound command channel from local node code to the Swarm loop.
const COMMAND_CHANNEL_CAPACITY: usize = 1024;

/// Capacity of the outbound event channel from the Swarm loop to the local node runtime.
const EVENT_CHANNEL_CAPACITY: usize = 4096;

/// Maximum peer listen addresses stored per `identify` message (anti-memory-spam bound).
const MAX_IDENTIFY_ADDRS_PER_PEER: usize = 8;

/// Soft cap on disconnected peers retained in the strike table (anti-Sybil memory bound).
const MAX_TRACKED_STRIKE_PEERS: usize = 4096;

/// Bootnode reconnect cadence when a node has configured bootnodes and zero peers.
const BOOTNODE_RETRY_INTERVAL: Duration = Duration::from_secs(2);

/// Configuration for [`spawn_p2p`].
#[derive(Debug, Clone)]
pub struct P2pConfig {
    pub listen_addrs: Vec<Multiaddr>,
    pub bootnodes: Vec<Multiaddr>,
    pub chain_id: u64,
    pub max_peers: usize,
    pub max_peer_strikes: u32,
}

impl P2pConfig {
    /// Creates a new configuration for `chain_id` with [`DEFAULT_MAX_PEERS`] and
    /// [`DEFAULT_MAX_PEER_STRIKES`].
    pub fn new(chain_id: u64, listen_addrs: Vec<Multiaddr>, bootnodes: Vec<Multiaddr>) -> Self {
        Self {
            listen_addrs,
            bootnodes,
            chain_id,
            max_peers: DEFAULT_MAX_PEERS,
            max_peer_strikes: DEFAULT_MAX_PEER_STRIKES,
        }
    }

    /// Overrides the maximum misbehavior strikes permitted before banning a peer.
    pub const fn with_max_peer_strikes(mut self, max_peer_strikes: u32) -> Self {
        self.max_peer_strikes = max_peer_strikes;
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
            max_peer_strikes: DEFAULT_MAX_PEER_STRIKES,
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
    PeerBanned {
        peer: PeerId,
        reason: String,
    },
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
}

/// Thread-safe, clonable control handle to a running Project Eleva P2P Swarm task.
#[derive(Clone, Debug)]
pub struct P2pHandle {
    local_peer_id: PeerId,
    active_peers: Arc<AtomicUsize>,
    gossip_ready_peers: Arc<AtomicUsize>,
    banned_peers: Arc<AtomicUsize>,
    kademlia_routing_peers: Arc<AtomicUsize>,
    denied_connections: Arc<AtomicUsize>,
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
    if config.max_peer_strikes == 0 {
        return Err(NetworkError::InvalidConfig(
            "max_peer_strikes must be greater than zero".into(),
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
    let banned_peers = Arc::new(AtomicUsize::new(0));
    let kademlia_routing_peers = Arc::new(AtomicUsize::new(0));
    let denied_connections = Arc::new(AtomicUsize::new(0));

    let (cmd_tx, cmd_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
    let (event_tx, event_rx) = mpsc::channel(EVENT_CHANNEL_CAPACITY);

    let handle = P2pHandle {
        local_peer_id,
        active_peers: Arc::clone(&active_peers),
        gossip_ready_peers: Arc::clone(&gossip_ready_peers),
        banned_peers: Arc::clone(&banned_peers),
        kademlia_routing_peers: Arc::clone(&kademlia_routing_peers),
        denied_connections: Arc::clone(&denied_connections),
        cmd_tx,
    };

    let state = SwarmState {
        tx_topic_hash: tx_topic.hash(),
        consensus_topic_hash: consensus_topic.hash(),
        max_peers: config.max_peers,
        max_peer_strikes: config.max_peer_strikes,
        connected_peers: HashSet::new(),
        peer_topics: HashMap::new(),
        peer_strikes: HashMap::new(),
        active_peers,
        gossip_ready_peers,
        banned_peers,
        kademlia_routing_peers,
        denied_connections,
        event_tx,
    };

    let bootnodes = config.bootnodes;

    tokio::spawn(async move {
        run_swarm_loop(swarm, tx_topic, consensus_topic, bootnodes, state, cmd_rx).await;
    });

    Ok((handle, event_rx))
}

struct SwarmState {
    tx_topic_hash: TopicHash,
    consensus_topic_hash: TopicHash,
    max_peers: usize,
    max_peer_strikes: u32,
    connected_peers: HashSet<PeerId>,
    peer_topics: HashMap<PeerId, HashSet<TopicHash>>,
    peer_strikes: HashMap<PeerId, u32>,
    active_peers: Arc<AtomicUsize>,
    gossip_ready_peers: Arc<AtomicUsize>,
    banned_peers: Arc<AtomicUsize>,
    kademlia_routing_peers: Arc<AtomicUsize>,
    denied_connections: Arc<AtomicUsize>,
    event_tx: mpsc::Sender<P2pEvent>,
}

impl SwarmState {
    fn emit(&self, event: P2pEvent) -> bool {
        emit_event(&self.event_tx, event)
    }

    fn refresh_gossip_ready_count(&self) {
        let ready = self
            .peer_topics
            .values()
            .filter(|topics| {
                topics.contains(&self.tx_topic_hash) && topics.contains(&self.consensus_topic_hash)
            })
            .count();
        self.gossip_ready_peers.store(ready, Ordering::Relaxed);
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
                return self.emit(P2pEvent::PeerBanned { peer, reason });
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

    fn handle_swarm_event(
        &mut self,
        swarm: &mut Swarm<ElevaBehaviour>,
        event: SwarmEvent<ElevaBehaviourEvent>,
    ) -> bool {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                info!(%address, peer_id = %swarm.local_peer_id(), "P2P listener bound");
                self.emit(P2pEvent::ListeningOn(address))
            }
            SwarmEvent::ConnectionEstablished { peer_id, .. } => {
                if !self.connected_peers.contains(&peer_id)
                    && self.connected_peers.len() >= self.max_peers
                {
                    warn!(
                        %peer_id,
                        max_peers = self.max_peers,
                        "rejecting connection above max_peers cap"
                    );
                    let _ = swarm.disconnect_peer_id(peer_id);
                    return true;
                }
                if self.connected_peers.insert(peer_id) {
                    self.active_peers
                        .store(self.connected_peers.len(), Ordering::Relaxed);
                    info!(
                        %peer_id,
                        active = self.connected_peers.len(),
                        "P2P peer connected"
                    );
                    return self.emit(P2pEvent::PeerConnected(peer_id));
                }
                true
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                num_established,
                ..
            } => {
                if num_established == 0 && self.connected_peers.remove(&peer_id) {
                    self.active_peers
                        .store(self.connected_peers.len(), Ordering::Relaxed);
                    self.peer_topics.remove(&peer_id);
                    self.refresh_gossip_ready_count();
                    info!(
                        %peer_id,
                        active = self.connected_peers.len(),
                        "P2P peer disconnected"
                    );
                    return self.emit(P2pEvent::PeerDisconnected(peer_id));
                }
                true
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                debug!(?peer_id, %error, "outbound P2P dial failed");
                true
            }
            SwarmEvent::IncomingConnectionError { error, .. } => {
                if matches!(error, ListenError::Denied { .. }) {
                    self.denied_connections.fetch_add(1, Ordering::Relaxed);
                    warn!(%error, "denied inbound P2P connection from blocked peer");
                } else {
                    debug!(%error, "inbound P2P connection error");
                }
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
                            return self.record_peer_strike(
                                swarm,
                                propagation_source,
                                format!(
                                    "oversized gossipsub message ({} > {MAX_GOSSIP_MESSAGE_BYTES} bytes)",
                                    message.data.len()
                                ),
                            );
                        }
                        if message.topic == self.tx_topic_hash {
                            match Transaction::decode_canonical(&message.data) {
                                Ok(tx) => {
                                    return self.emit(P2pEvent::GossipTransaction {
                                        from: propagation_source,
                                        tx,
                                    });
                                }
                                Err(err) => {
                                    warn!(
                                        peer = %propagation_source,
                                        bytes = message.data.len(),
                                        %err,
                                        "dropping malformed canonical transaction frame"
                                    );
                                    return self.record_peer_strike(
                                        swarm,
                                        propagation_source,
                                        format!("malformed canonical transaction frame: {err}"),
                                    );
                                }
                            }
                        } else if message.topic == self.consensus_topic_hash {
                            match ConsensusMessage::decode_canonical(&message.data) {
                                Ok(decoded) => {
                                    return self.emit(P2pEvent::GossipConsensus {
                                        from: propagation_source,
                                        message: decoded,
                                    });
                                }
                                Err(err) => {
                                    warn!(
                                        peer = %propagation_source,
                                        bytes = message.data.len(),
                                        %err,
                                        "dropping malformed canonical consensus frame"
                                    );
                                    return self.record_peer_strike(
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
                        }
                        true
                    }
                    gossipsub::Event::Subscribed { peer_id, topic } => {
                        self.peer_topics.entry(peer_id).or_default().insert(topic);
                        self.refresh_gossip_ready_count();
                        trace!(%peer_id, "remote peer subscribed to gossipsub topic");
                        true
                    }
                    gossipsub::Event::Unsubscribed { peer_id, topic } => {
                        if let Some(topics) = self.peer_topics.get_mut(&peer_id) {
                            topics.remove(&topic);
                        }
                        self.refresh_gossip_ready_count();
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
                        } => self.emit(P2pEvent::SyncRequestReceived {
                            peer,
                            request,
                            channel,
                        }),
                        request_response::Message::Response { response, .. } => {
                            self.emit(P2pEvent::SyncResponseReceived { peer, response })
                        }
                    },
                    request_response::Event::OutboundFailure {
                        peer,
                        request_id,
                        error,
                        ..
                    } => {
                        warn!(%peer, %request_id, %error, "outbound sync request failed");
                        true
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
                        self.refresh_kademlia_routing_count(swarm);
                    }
                    true
                }
                ElevaBehaviourEvent::Ping(ping_ev) => {
                    trace!(peer = %ping_ev.peer, result = ?ping_ev.result, "ping event");
                    true
                }
                ElevaBehaviourEvent::Kademlia(kad_ev) => {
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
                    true
                }
                ElevaBehaviourEvent::BlockList(never) => match never {},
            },
            _ => true,
        }
    }
}

async fn run_swarm_loop(
    mut swarm: Swarm<ElevaBehaviour>,
    tx_topic: IdentTopic,
    consensus_topic: IdentTopic,
    bootnodes: Vec<Multiaddr>,
    mut state: SwarmState,
    mut cmd_rx: mpsc::Receiver<P2pCommand>,
) {
    // Initiate initial dials to any configured bootnodes.
    for addr in &bootnodes {
        dial_addr(&mut swarm, addr).await;
    }

    let mut retry_ticker = tokio::time::interval(BOOTNODE_RETRY_INTERVAL);
    retry_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick since we already dialed bootnodes above.
    retry_ticker.tick().await;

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
                        let req_id = swarm.behaviour_mut().sync.send_request(&peer, request);
                        trace!(%peer, %req_id, "dispatched outbound sync request");
                    }
                    P2pCommand::RespondSync { channel, response } => {
                        if swarm.behaviour_mut().sync.send_response(channel, response).is_err() {
                            warn!("failed to send sync response: response channel closed or timed out");
                        }
                    }
                    P2pCommand::ReportPeerMisbehavior { peer, reason } => {
                        if !state.record_peer_strike(&mut swarm, peer, reason) {
                            break;
                        }
                    }
                    P2pCommand::UnbanPeer(peer) => {
                        state.unban_peer(&mut swarm, peer);
                    }
                    P2pCommand::Shutdown => {
                        info!(peer_id = %swarm.local_peer_id(), "shutting down Eleva P2P swarm");
                        break;
                    }
                }
            }
            _ = retry_ticker.tick(), if !bootnodes.is_empty() => {
                if state.connected_peers.is_empty() {
                    for addr in &bootnodes {
                        dial_addr(&mut swarm, addr).await;
                    }
                }
            }
            swarm_event = swarm.select_next_some() => {
                if !state.handle_swarm_event(&mut swarm, swarm_event) {
                    break;
                }
            }
        }
    }

    state.active_peers.store(0, Ordering::Relaxed);
    state.gossip_ready_peers.store(0, Ordering::Relaxed);
    state.kademlia_routing_peers.store(0, Ordering::Relaxed);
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

/// Dials `addr`, resolving `/dns`, `/dns4`, or `/dns6` hostnames via Tokio if present.
async fn dial_addr(swarm: &mut Swarm<ElevaBehaviour>, addr: &Multiaddr) {
    let resolved = resolve_multiaddr_dns(addr).await;
    if let Err(err) = swarm.dial(resolved.clone()) {
        debug!(%addr, %resolved, %err, "failed to initiate P2P dial");
    }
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
