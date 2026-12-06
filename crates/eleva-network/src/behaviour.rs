//! Composite `libp2p` [`NetworkBehaviour`] for Project Eleva nodes.

use crate::error::NetworkError;
use crate::protocol::{
    ElevaPqCodec, ElevaSyncCodec, MAX_GOSSIP_MESSAGE_BYTES, PQ_TRANSPORT_PROTOCOL, SYNC_PROTOCOL,
    TOPIC_CONSENSUS, TOPIC_TXS,
};
use eleva_crypto::raw_sha384;
use libp2p::allow_block_list;
use libp2p::gossipsub;
use libp2p::identify;
use libp2p::identity::Keypair;
use libp2p::kad;
use libp2p::ping;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::{PeerId, StreamProtocol};
use std::collections::HashMap;
use std::time::Duration;

/// Score penalty weight per (squared) invalid message delivered by a peer on an Eleva topic.
/// Two rejected messages (`-20 * 2^2 = -80`) put a peer at the gossipsub graylist threshold, after
/// which its gossip is ignored until the penalty decays.
pub const INVALID_MESSAGE_PENALTY_WEIGHT: f64 = -20.0;

/// Gossipsub peer-scoring parameters for Eleva's two topics.
///
/// Only *invalid* messages (those the node reports as `Reject`: malformed frames, bad
/// signatures, wrong chain) are penalised. Mesh-delivery-rate penalties are disabled because an
/// idle testnet legitimately carries little traffic, and IP-colocation penalties are disabled
/// because the P2P service enforces its own per-IP inbound connection limit.
pub fn eleva_peer_score_params() -> gossipsub::PeerScoreParams {
    let topic = || gossipsub::TopicScoreParams {
        topic_weight: 1.0,
        time_in_mesh_weight: 0.01,
        time_in_mesh_quantum: Duration::from_secs(1),
        time_in_mesh_cap: 10.0,
        first_message_deliveries_weight: 0.5,
        first_message_deliveries_decay: 0.9,
        first_message_deliveries_cap: 20.0,
        mesh_message_deliveries_weight: 0.0,
        mesh_failure_penalty_weight: 0.0,
        invalid_message_deliveries_weight: INVALID_MESSAGE_PENALTY_WEIGHT,
        invalid_message_deliveries_decay: 0.9,
        ..Default::default()
    };
    let mut topics = HashMap::new();
    topics.insert(gossipsub::IdentTopic::new(TOPIC_TXS).hash(), topic());
    topics.insert(gossipsub::IdentTopic::new(TOPIC_CONSENSUS).hash(), topic());
    gossipsub::PeerScoreParams {
        topics,
        ip_colocation_factor_weight: 0.0,
        ..Default::default()
    }
}

mod derive_behaviour {
    // Upstream `libp2p-swarm-derive 0.36.0` expands an `Infallible` arm inside its
    // generated `NetworkBehaviour` impl that triggers `unreachable_code` on Rust 1.100+.
    // Scoping the allow to this minimal submodule keeps all handwritten code fully linted.
    #![allow(unreachable_code)]

    use crate::protocol::{ElevaPqCodec, ElevaSyncCodec};
    use libp2p::allow_block_list;
    use libp2p::gossipsub;
    use libp2p::identify;
    use libp2p::kad;
    use libp2p::ping;
    use libp2p::request_response;
    use libp2p::swarm::NetworkBehaviour;

    /// Composite libp2p network behaviour combining Gossipsub dissemination,
    /// canonical ECBE block/status sync, hybrid post-quantum encrypted transport,
    /// peer identification, keep-alive pings, Kademlia DHT peer discovery, and
    /// connection-layer peer blocking.
    #[derive(NetworkBehaviour)]
    pub struct ElevaBehaviour {
        pub gossipsub: gossipsub::Behaviour,
        pub sync: request_response::Behaviour<ElevaSyncCodec>,
        pub pq_transport: request_response::Behaviour<ElevaPqCodec>,
        pub identify: identify::Behaviour,
        pub ping: ping::Behaviour,
        pub kademlia: kad::Behaviour<kad::store::MemoryStore>,
        pub block_list: allow_block_list::Behaviour<allow_block_list::BlockedPeers>,
    }
}

pub use derive_behaviour::{ElevaBehaviour, ElevaBehaviourEvent};

impl ElevaBehaviour {
    /// Builds a new [`ElevaBehaviour`] configured for `chain_id`.
    pub fn new(keypair: &Keypair, chain_id: u64) -> Result<Self, NetworkError> {
        let local_peer_id = PeerId::from(keypair.public());

        // Content-addressed SHA-384 message IDs deduplicate identical transactions,
        // votes, and finalized blocks across the Gossipsub overlay.
        let message_id_fn = |message: &gossipsub::Message| {
            let digest = raw_sha384(&message.data);
            gossipsub::MessageId::from(digest.as_bytes().to_vec())
        };

        // `validate_messages`: received messages are only forwarded to other peers once the
        // P2P service reports them `Accept`ed (after decoding and, with application validation,
        // after the node verified them); `Reject`ed ones lower the sender's peer score.
        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_initial_delay(Duration::from_millis(100))
            .heartbeat_interval(Duration::from_millis(250))
            .validation_mode(gossipsub::ValidationMode::Strict)
            .validate_messages()
            .message_id_fn(message_id_fn)
            .max_transmit_size(MAX_GOSSIP_MESSAGE_BYTES)
            .build()
            .map_err(|e| NetworkError::Behaviour(format!("invalid gossipsub config: {e}")))?;

        let mut gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(keypair.clone()),
            gossipsub_config,
        )
        .map_err(|e| NetworkError::Behaviour(format!("gossipsub init failed: {e}")))?;
        gossipsub
            .with_peer_score(
                eleva_peer_score_params(),
                gossipsub::PeerScoreThresholds::default(),
            )
            .map_err(|e| NetworkError::Behaviour(format!("gossipsub peer scoring: {e}")))?;

        let sync = request_response::Behaviour::with_codec(
            ElevaSyncCodec,
            [(StreamProtocol::new(SYNC_PROTOCOL), ProtocolSupport::Full)],
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(30))
                .with_max_concurrent_streams(32),
        );

        let pq_transport = request_response::Behaviour::with_codec(
            ElevaPqCodec,
            [(
                StreamProtocol::new(PQ_TRANSPORT_PROTOCOL),
                ProtocolSupport::Full,
            )],
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(30))
                .with_max_concurrent_streams(32),
        );

        let identify_config =
            identify::Config::new(format!("/eleva/v1/chain/{chain_id:016x}"), keypair.public())
                .with_agent_version(format!("eleva-network/{}", env!("CARGO_PKG_VERSION")));
        let identify = identify::Behaviour::new(identify_config);

        let ping = ping::Behaviour::new(ping::Config::new());

        let kad_protocol = StreamProtocol::try_from_owned(format!("/eleva/v1/kad/{chain_id:016x}"))
            .map_err(|e| NetworkError::Behaviour(format!("invalid kademlia protocol name: {e}")))?;
        let mut kad_config = kad::Config::new(kad_protocol);
        kad_config.set_query_timeout(Duration::from_secs(30));
        let kad_store = kad::store::MemoryStore::new(local_peer_id);
        let mut kademlia = kad::Behaviour::with_config(local_peer_id, kad_store, kad_config);
        // Server mode enables full decentralized DHT routing and FIND_NODE responses
        // across both public networks and private/localhost testnets.
        kademlia.set_mode(Some(kad::Mode::Server));

        let block_list = allow_block_list::Behaviour::default();

        Ok(Self {
            gossipsub,
            sync,
            pq_transport,
            identify,
            ping,
            kademlia,
            block_list,
        })
    }
}
