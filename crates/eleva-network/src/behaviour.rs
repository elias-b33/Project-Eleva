//! Composite `libp2p` [`NetworkBehaviour`] for Project Eleva nodes.

use crate::error::NetworkError;
use crate::protocol::{ElevaSyncCodec, MAX_GOSSIP_MESSAGE_BYTES, SYNC_PROTOCOL};
use eleva_crypto::raw_sha384;
use libp2p::gossipsub;
use libp2p::identify;
use libp2p::identity::Keypair;
use libp2p::ping;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::StreamProtocol;
use std::time::Duration;

mod derive_behaviour {
    // Upstream `libp2p-swarm-derive 0.36.0` expands an `Infallible` arm inside its
    // generated `NetworkBehaviour` impl that triggers `unreachable_code` on Rust 1.100+.
    // Scoping the allow to this minimal submodule keeps all handwritten code fully linted.
    #![allow(unreachable_code)]

    use crate::protocol::ElevaSyncCodec;
    use libp2p::gossipsub;
    use libp2p::identify;
    use libp2p::ping;
    use libp2p::request_response;
    use libp2p::swarm::NetworkBehaviour;

    /// Composite libp2p network behaviour combining Gossipsub dissemination,
    /// canonical ECBE block/status sync, peer identification, and keep-alive pings.
    #[derive(NetworkBehaviour)]
    pub struct ElevaBehaviour {
        pub gossipsub: gossipsub::Behaviour,
        pub sync: request_response::Behaviour<ElevaSyncCodec>,
        pub identify: identify::Behaviour,
        pub ping: ping::Behaviour,
    }
}

pub use derive_behaviour::{ElevaBehaviour, ElevaBehaviourEvent};

impl ElevaBehaviour {
    /// Builds a new [`ElevaBehaviour`] configured for `chain_id`.
    pub fn new(keypair: &Keypair, chain_id: u64) -> Result<Self, NetworkError> {
        // Content-addressed SHA-384 message IDs deduplicate identical transactions,
        // votes, and finalized blocks across the Gossipsub overlay.
        let message_id_fn = |message: &gossipsub::Message| {
            let digest = raw_sha384(&message.data);
            gossipsub::MessageId::from(digest.as_bytes().to_vec())
        };

        let gossipsub_config = gossipsub::ConfigBuilder::default()
            .heartbeat_initial_delay(Duration::from_millis(100))
            .heartbeat_interval(Duration::from_millis(250))
            .validation_mode(gossipsub::ValidationMode::Strict)
            .message_id_fn(message_id_fn)
            .max_transmit_size(MAX_GOSSIP_MESSAGE_BYTES)
            .build()
            .map_err(|e| NetworkError::Behaviour(format!("invalid gossipsub config: {e}")))?;

        let gossipsub = gossipsub::Behaviour::new(
            gossipsub::MessageAuthenticity::Signed(keypair.clone()),
            gossipsub_config,
        )
        .map_err(|e| NetworkError::Behaviour(format!("gossipsub init failed: {e}")))?;

        let sync = request_response::Behaviour::with_codec(
            ElevaSyncCodec,
            [(StreamProtocol::new(SYNC_PROTOCOL), ProtocolSupport::Full)],
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(30))
                .with_max_concurrent_streams(32),
        );

        let identify_config = identify::Config::new(
            format!("/eleva/v1/chain/{chain_id:016x}"),
            keypair.public(),
        )
        .with_agent_version(format!("eleva-network/{}", env!("CARGO_PKG_VERSION")));
        let identify = identify::Behaviour::new(identify_config);

        let ping = ping::Behaviour::new(ping::Config::new());

        Ok(Self {
            gossipsub,
            sync,
            identify,
            ping,
        })
    }
}
