//! Per-peer Hybrid Post-Quantum session manager for `eleva-network`.
//!
//! Tracks pending `ML-KEM-1024 + X25519 + ML-DSA-87` initiator handshakes and active
//! authenticated `AES-256-GCM` session ciphers keyed by libp2p [`PeerId`].
//!
//! Ephemeral handshake keys and symmetric session ciphers are automatically zeroized on
//! peer disconnect, ban, replacement, or drop.

use eleva_crypto::pq_transport::{
    PqEncryptedFrame, PqHandshakeInit, PqHandshakeResponse, PqInitiatorState, PqSessionCipher,
    respond_pq_handshake,
};
use eleva_crypto::{Address, CryptoError, Hash384, KeyPair, PublicKey, SignatureAlgorithm};
use libp2p::PeerId;
use std::collections::HashMap;
use std::fmt;

/// Manages pending hybrid PQ handshakes and established [`PqSessionCipher`] sessions per peer.
pub struct PqSessionManager {
    chain_id: u64,
    identity_kp: KeyPair,
    local_address: Address,
    max_sessions: usize,
    pending: HashMap<PeerId, PqInitiatorState>,
    sessions: HashMap<PeerId, PqSessionCipher>,
}

impl fmt::Debug for PqSessionManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PqSessionManager")
            .field("chain_id", &self.chain_id)
            .field("local_address", &self.local_address)
            .field("max_sessions", &self.max_sessions)
            .field("pending_handshakes", &self.pending.len())
            .field("active_sessions", &self.sessions.len())
            .finish()
    }
}

impl PqSessionManager {
    /// Creates a new manager bound to `chain_id` and a validated `ML-DSA-87` node transport keypair.
    pub fn new(
        chain_id: u64,
        identity_kp: KeyPair,
        max_sessions: usize,
    ) -> Result<Self, CryptoError> {
        if identity_kp.algorithm() != SignatureAlgorithm::MlDsa87 {
            return Err(CryptoError::AlgorithmMismatch {
                expected: SignatureAlgorithm::MlDsa87.to_u8(),
                actual: identity_kp.algorithm().to_u8(),
            });
        }
        let local_address = Address::from_public_key(identity_kp.public_key());
        Ok(Self {
            chain_id,
            identity_kp,
            local_address,
            max_sessions: max_sessions.max(1),
            pending: HashMap::new(),
            sessions: HashMap::new(),
        })
    }

    /// Returns the chain ID bound to all PQ transport handshakes.
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Returns the Eleva address derived from this node's `ML-DSA-87` PQ transport identity key.
    pub const fn local_address(&self) -> Address {
        self.local_address
    }

    /// Returns this node's `ML-DSA-87` PQ transport public key.
    pub fn local_mldsa_pk(&self) -> &PublicKey {
        self.identity_kp.public_key()
    }

    /// Returns the number of active established hybrid PQ sessions.
    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    /// Returns the number of in-progress outbound PQ handshakes awaiting responder replies.
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Returns `true` if `peer` currently has an active hybrid PQ session.
    pub fn has_session(&self, peer: &PeerId) -> bool {
        self.sessions.contains_key(peer)
    }

    /// Returns the active [`Hash384`] session ID for `peer`, if established.
    pub fn session_id(&self, peer: &PeerId) -> Option<Hash384> {
        self.sessions.get(peer).map(PqSessionCipher::session_id)
    }

    /// Starts a fresh hybrid PQ handshake with `peer`, storing the ephemeral initiator state
    /// and returning the signed [`PqHandshakeInit`] to transmit over the wire.
    pub fn initiate_handshake(&mut self, peer: PeerId) -> Result<PqHandshakeInit, CryptoError> {
        if !self.pending.contains_key(&peer) && self.pending.len() >= self.max_sessions {
            return Err(CryptoError::KeyDerivationFailed);
        }
        let (state, init_msg) = PqInitiatorState::initiate(self.chain_id, &self.identity_kp)?;
        self.pending.insert(peer, state);
        Ok(init_msg)
    }

    /// Validates an inbound [`PqHandshakeInit`] from `peer`, derives and installs the responder
    /// [`PqSessionCipher`], and returns `(response, peer_address, session_id)`.
    pub fn handle_handshake_init(
        &mut self,
        peer: PeerId,
        init: &PqHandshakeInit,
    ) -> Result<(PqHandshakeResponse, Address, Hash384), CryptoError> {
        if !self.sessions.contains_key(&peer) && self.sessions.len() >= self.max_sessions {
            return Err(CryptoError::KeyDerivationFailed);
        }
        let (resp, cipher) = respond_pq_handshake(self.chain_id, &self.identity_kp, init)?;
        let peer_address = cipher.peer_address();
        let session_id = cipher.session_id();
        self.pending.remove(&peer);
        self.sessions.insert(peer, cipher);
        Ok((resp, peer_address, session_id))
    }

    /// Completes a pending outbound handshake with `peer` upon receiving its [`PqHandshakeResponse`],
    /// installs the initiator [`PqSessionCipher`], and returns `(peer_address, session_id)`.
    pub fn handle_handshake_response(
        &mut self,
        peer: PeerId,
        resp: &PqHandshakeResponse,
    ) -> Result<(Address, Hash384), CryptoError> {
        let state = self
            .pending
            .remove(&peer)
            .ok_or(CryptoError::VerificationFailed)?;
        if !self.sessions.contains_key(&peer) && self.sessions.len() >= self.max_sessions {
            return Err(CryptoError::KeyDerivationFailed);
        }
        let cipher = state.complete(resp)?;
        let peer_address = cipher.peer_address();
        let session_id = cipher.session_id();
        self.sessions.insert(peer, cipher);
        Ok((peer_address, session_id))
    }

    /// Encrypts `plaintext` under the active outbound `AES-256-GCM` session cipher for `peer`.
    pub fn encrypt_for(
        &mut self,
        peer: &PeerId,
        plaintext: &[u8],
    ) -> Result<PqEncryptedFrame, CryptoError> {
        let cipher = self
            .sessions
            .get_mut(peer)
            .ok_or(CryptoError::VerificationFailed)?;
        cipher.encrypt(plaintext)
    }

    /// Authenticates and decrypts `frame` under the active inbound `AES-256-GCM` session cipher
    /// for `peer`.
    pub fn decrypt_from(
        &mut self,
        peer: &PeerId,
        frame: &PqEncryptedFrame,
    ) -> Result<Vec<u8>, CryptoError> {
        let cipher = self
            .sessions
            .get_mut(peer)
            .ok_or(CryptoError::VerificationFailed)?;
        cipher.decrypt(frame)
    }

    /// Removes any pending handshake state for `peer`.
    pub fn clear_pending(&mut self, peer: &PeerId) -> bool {
        self.pending.remove(peer).is_some()
    }

    /// Removes and zeroizes both pending handshake state and any active PQ session for `peer`.
    pub fn remove_peer(&mut self, peer: &PeerId) -> bool {
        let removed_pending = self.pending.remove(peer).is_some();
        let removed_session = self.sessions.remove(peer).is_some();
        removed_pending || removed_session
    }
}
