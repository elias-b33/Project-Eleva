//! Error types for Project Eleva's libp2p networking layer.

use eleva_core::CoreError;
use thiserror::Error;

/// Errors returned by `eleva-network` transport setup, codec framing, and command handling.
#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("failed to configure P2P transport: {0}")]
    Transport(String),

    #[error("failed to initialize P2P network behaviour: {0}")]
    Behaviour(String),

    #[error("failed to listen on multiaddr '{addr}': {reason}")]
    Listen { addr: String, reason: String },

    #[error("failed to dial multiaddr '{addr}': {reason}")]
    Dial { addr: String, reason: String },

    #[error("failed to subscribe to gossipsub topic '{topic}': {reason}")]
    Subscribe { topic: String, reason: String },

    #[error("invalid P2P configuration: {0}")]
    InvalidConfig(String),

    #[error("canonical protocol codec error: {0}")]
    Codec(#[from] CoreError),

    #[error("P2P payload size {actual} exceeds protocol maximum {max} bytes")]
    MessageTooLarge { actual: usize, max: usize },

    #[error("P2P service command channel closed")]
    ChannelClosed,

    #[error("P2P {0} queue is full; message dropped")]
    QueueFull(&'static str),

    #[error("P2P node identity error: {0}")]
    Identity(String),
}
