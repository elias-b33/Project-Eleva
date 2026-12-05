//! Zero-mock Hybrid Post-Quantum Transport Encryption integration tests.
//!
//! Exercises real NIST FIPS 203 `ML-KEM-1024` + RFC 7748 `X25519` + NIST FIPS 204
//! `ML-DSA-87` + `HKDF-SHA384` + `AES-256-GCM` both directly and over live localhost
//! `libp2p` (`TCP+Noise+Yamux`) sockets on `/eleva/v1/pq/1.0.0`.

use eleva_crypto::pq_transport::{
    ML_KEM_1024_CT_LEN, ML_KEM_1024_EK_LEN, PQ_NONCE_LEN, PQ_TRANSPORT_VERSION_V1,
    PqEncryptedFrame, PqHandshakeInit, PqInitiatorState, X25519_PK_LEN,
    pq_transport_signing_context, respond_pq_handshake,
};
use eleva_crypto::{
    Address, CryptoError, Hash384, KeyPair, ML_DSA_87_SIG_LEN, Network, SignatureAlgorithm,
    tagged_hash_parts,
};
use eleva_network::{
    ElevaPqCodec, Multiaddr, P2pConfig, P2pEvent, PQ_TRANSPORT_PROTOCOL, PqEvent,
    PqTransportRequest, PqTransportResponse, spawn_p2p,
};
use futures_util::StreamExt;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::SwarmEvent;
use libp2p::{PeerId, StreamProtocol, SwarmBuilder};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tokio::time::{Instant, sleep, timeout};

const TEST_TIMEOUT: Duration = Duration::from_secs(20);

async fn wait_for_listen_addr(rx: &mut mpsc::Receiver<P2pEvent>) -> Multiaddr {
    timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(P2pEvent::ListeningOn(addr)) => return addr,
                Some(_) => continue,
                None => panic!("P2P event channel closed before ListeningOn"),
            }
        }
    })
    .await
    .expect("timed out waiting for ListeningOn")
}

async fn wait_for_peer_connected(rx: &mut mpsc::Receiver<P2pEvent>, expected: PeerId) {
    timeout(Duration::from_secs(10), async {
        loop {
            match rx.recv().await {
                Some(P2pEvent::PeerConnected(peer)) if peer == expected => return,
                Some(_) => continue,
                None => panic!("P2P event channel closed before PeerConnected({expected})"),
            }
        }
    })
    .await
    .expect("timed out waiting for PeerConnected")
}

#[test]
fn hybrid_mlkem1024_x25519_mldsa87_handshake_and_bidirectional_aead_roundtrip() {
    let chain_id = Network::Testnet.chain_id();
    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice ML-DSA-87 kp");
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob ML-DSA-87 kp");

    let (init_state, init_msg) =
        PqInitiatorState::initiate(chain_id, &alice_kp).expect("initiate PQ handshake");

    assert_eq!(init_msg.version, PQ_TRANSPORT_VERSION_V1);
    assert_eq!(init_msg.chain_id, chain_id);
    assert_eq!(init_msg.ml_kem_ek.len(), ML_KEM_1024_EK_LEN);
    assert_eq!(init_msg.x25519_pk.len(), X25519_PK_LEN);
    assert_eq!(init_msg.client_nonce.len(), PQ_NONCE_LEN);
    assert_eq!(init_msg.signature.as_bytes().len(), ML_DSA_87_SIG_LEN);

    // Verify redacted Debug on PqInitiatorState leaks zero secret key material.
    let init_state_debug = format!("{init_state:?}");
    assert!(init_state_debug.contains("ml_kem_dk: \"<REDACTED>\""));
    assert!(init_state_debug.contains("x25519_sk: \"<REDACTED>\""));

    let (resp_msg, mut bob_cipher) =
        respond_pq_handshake(chain_id, &bob_kp, &init_msg).expect("respond PQ handshake");

    assert_eq!(resp_msg.version, PQ_TRANSPORT_VERSION_V1);
    assert_eq!(resp_msg.chain_id, chain_id);
    assert_eq!(resp_msg.ml_kem_ct.len(), ML_KEM_1024_CT_LEN);
    assert_eq!(resp_msg.x25519_pk.len(), X25519_PK_LEN);
    assert_eq!(resp_msg.server_nonce.len(), PQ_NONCE_LEN);
    assert_eq!(resp_msg.signature.as_bytes().len(), ML_DSA_87_SIG_LEN);

    let mut alice_cipher = init_state
        .complete(&resp_msg)
        .expect("complete PQ handshake");

    assert_eq!(alice_cipher.session_id(), bob_cipher.session_id());
    assert!(!alice_cipher.session_id().is_zero());
    assert_eq!(
        alice_cipher.peer_address(),
        Address::from_public_key(bob_kp.public_key())
    );
    assert_eq!(
        bob_cipher.peer_address(),
        Address::from_public_key(alice_kp.public_key())
    );
    assert_eq!(alice_cipher.peer_mldsa_pk(), bob_kp.public_key());
    assert_eq!(bob_cipher.peer_mldsa_pk(), alice_kp.public_key());

    // Verify redacted Debug on both session ciphers contains zero key or IV salt bytes.
    for cipher in [&alice_cipher, &bob_cipher] {
        let dbg = format!("{cipher:?}");
        assert!(dbg.contains("tx_key: \"<REDACTED>\""));
        assert!(dbg.contains("rx_key: \"<REDACTED>\""));
        assert!(dbg.contains("tx_iv_salt: \"<REDACTED>\""));
        assert!(dbg.contains("rx_iv_salt: \"<REDACTED>\""));
        assert!(!dbg.contains("Zeroizing"));
    }

    // Bidirectional multi-frame AES-256-GCM roundtrip (empty, identical plaintexts, large payload).
    let a_msg_0 = b"".to_vec();
    let a_msg_1 = b"eleva post-quantum block propagation payload".to_vec();
    let a_msg_2 = b"eleva post-quantum block propagation payload".to_vec();
    let a_msg_3 = vec![0x5Au8; 64 * 1024];

    let f0 = alice_cipher.encrypt(&a_msg_0).expect("alice encrypt 0");
    let f1 = alice_cipher.encrypt(&a_msg_1).expect("alice encrypt 1");
    let f2 = alice_cipher.encrypt(&a_msg_2).expect("alice encrypt 2");
    let f3 = alice_cipher.encrypt(&a_msg_3).expect("alice encrypt 3");

    assert_eq!(f0.seq, 0);
    assert_eq!(f1.seq, 1);
    assert_eq!(f2.seq, 2);
    assert_eq!(f3.seq, 3);
    assert_eq!(alice_cipher.tx_seq(), 4);
    assert_ne!(
        f1.ciphertext, f2.ciphertext,
        "distinct sequence nonces must produce distinct ciphertexts for identical plaintexts"
    );

    assert_eq!(bob_cipher.decrypt(&f0).expect("bob decrypt 0"), a_msg_0);
    assert_eq!(bob_cipher.decrypt(&f1).expect("bob decrypt 1"), a_msg_1);
    assert_eq!(bob_cipher.decrypt(&f2).expect("bob decrypt 2"), a_msg_2);
    assert_eq!(bob_cipher.decrypt(&f3).expect("bob decrypt 3"), a_msg_3);
    assert_eq!(bob_cipher.rx_expected_seq(), 4);

    // Reverse direction (Bob -> Alice) uses independent directional keys and sequence space.
    let b_msg_0 = b"validator quorum vote ack".to_vec();
    let b_msg_1 = b"hybrid ml-kem-1024 + x25519 verified".to_vec();

    let bf0 = bob_cipher.encrypt(&b_msg_0).expect("bob encrypt 0");
    let bf1 = bob_cipher.encrypt(&b_msg_1).expect("bob encrypt 1");
    assert_eq!(bf0.seq, 0);
    assert_eq!(bf1.seq, 1);

    assert_eq!(alice_cipher.decrypt(&bf0).expect("alice decrypt 0"), b_msg_0);
    assert_eq!(alice_cipher.decrypt(&bf1).expect("alice decrypt 1"), b_msg_1);
    assert_eq!(alice_cipher.rx_expected_seq(), 2);
}

#[test]
fn pq_handshake_rejects_mitm_forged_signature_chain_mismatch_and_tampered_kem_ciphertext() {
    let testnet_id = Network::Testnet.chain_id();
    let devnet_id = Network::Devnet.chain_id();

    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice kp");
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob kp");
    let eve_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("eve kp");

    // 1. Cross-chain replay on Init must be rejected.
    let (_state_chain, init_testnet) =
        PqInitiatorState::initiate(testnet_id, &alice_kp).expect("initiate");
    assert_eq!(
        respond_pq_handshake(devnet_id, &bob_kp, &init_testnet).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 2. Unsupported version byte on Init must be rejected.
    let mut bad_ver_init = init_testnet.clone();
    bad_ver_init.version = 2;
    assert_eq!(
        respond_pq_handshake(testnet_id, &bob_kp, &bad_ver_init).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 3. MITM tampering with X25519 public key or ML-KEM encapsulation key invalidates signature.
    let mut mitm_x25519 = init_testnet.clone();
    mitm_x25519.x25519_pk[0] ^= 0x80;
    assert_eq!(
        respond_pq_handshake(testnet_id, &bob_kp, &mitm_x25519).unwrap_err(),
        CryptoError::VerificationFailed
    );

    let mut mitm_ek = init_testnet.clone();
    mitm_ek.ml_kem_ek[42] ^= 0x01;
    assert_eq!(
        respond_pq_handshake(testnet_id, &bob_kp, &mitm_ek).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 4. Forged signature signed by Eve while claiming Alice's ML-DSA-87 public key.
    let mut forged_init = init_testnet.clone();
    forged_init.signature = eve_kp
        .sign(
            b"forged handshake transcript",
            &pq_transport_signing_context(testnet_id),
        )
        .expect("eve sign");
    assert_eq!(
        respond_pq_handshake(testnet_id, &bob_kp, &forged_init).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 5. Truncated ML-KEM encapsulation key length must fail before parsing.
    let mut short_ek = init_testnet.clone();
    short_ek.ml_kem_ek.truncate(100);
    assert!(matches!(
        respond_pq_handshake(testnet_id, &bob_kp, &short_ek),
        Err(CryptoError::InvalidPublicKeyLength {
            expected: ML_KEM_1024_EK_LEN,
            actual: 100
        })
    ));

    // 6. Tampered ML-KEM ciphertext on PqHandshakeResponse must be rejected by initiator.
    let (state_ct, init_for_ct) =
        PqInitiatorState::initiate(testnet_id, &alice_kp).expect("initiate");
    let (mut tampered_resp, _bob_cipher) =
        respond_pq_handshake(testnet_id, &bob_kp, &init_for_ct).expect("respond");
    tampered_resp.ml_kem_ct[0] ^= 0xFF;
    assert_eq!(
        state_ct.complete(&tampered_resp).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 7. Forged response signature (signed by Eve claiming Bob's public key) must be rejected.
    let (state_sig, init_for_sig) =
        PqInitiatorState::initiate(testnet_id, &alice_kp).expect("initiate");
    let (mut forged_resp, _bob_cipher) =
        respond_pq_handshake(testnet_id, &bob_kp, &init_for_sig).expect("respond");
    forged_resp.signature = eve_kp
        .sign(b"forged response", &pq_transport_signing_context(testnet_id))
        .expect("eve sign resp");
    assert_eq!(
        state_sig.complete(&forged_resp).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 8. Response with mismatched chain_id must be rejected.
    let (state_chain_resp, init_for_chain_resp) =
        PqInitiatorState::initiate(testnet_id, &alice_kp).expect("initiate");
    let (mut wrong_chain_resp, _bob_cipher) =
        respond_pq_handshake(testnet_id, &bob_kp, &init_for_chain_resp).expect("respond");
    wrong_chain_resp.chain_id = devnet_id;
    assert_eq!(
        state_chain_resp.complete(&wrong_chain_resp).unwrap_err(),
        CryptoError::VerificationFailed
    );

    // 9. Malicious responder re-signing a response with a corrupted ML-KEM ciphertext
    //    triggers FIPS 203 implicit rejection -> mismatched keys and AEAD failure.
    let (state_implicit, init_implicit) =
        PqInitiatorState::initiate(testnet_id, &alice_kp).expect("initiate");
    let (mut re_signed_resp, mut honest_bob_cipher) =
        respond_pq_handshake(testnet_id, &bob_kp, &init_implicit).expect("respond");
    re_signed_resp.ml_kem_ct[17] ^= 0xAA;

    // Recompute full transcript hash and sign with Bob's key (simulating MITM/corrupted encaps).
    let init_hash = tagged_hash_parts(
        "PQ_NET_INIT_v1",
        &[
            &[init_implicit.version],
            &init_implicit.chain_id.to_le_bytes(),
            &[init_implicit.initiator_mldsa_pk.algorithm().to_u8()],
            &(init_implicit.initiator_mldsa_pk.as_bytes().len() as u32).to_le_bytes(),
            init_implicit.initiator_mldsa_pk.as_bytes(),
            &(init_implicit.ml_kem_ek.len() as u32).to_le_bytes(),
            &init_implicit.ml_kem_ek,
            &init_implicit.x25519_pk,
            &init_implicit.client_nonce,
        ],
    );
    let full_hash = tagged_hash_parts(
        "PQ_NET_FULL_v1",
        &[
            init_hash.as_bytes(),
            &[init_implicit.signature.algorithm().to_u8()],
            &(init_implicit.signature.as_bytes().len() as u32).to_le_bytes(),
            init_implicit.signature.as_bytes(),
            &[re_signed_resp.version],
            &re_signed_resp.chain_id.to_le_bytes(),
            &[re_signed_resp.responder_mldsa_pk.algorithm().to_u8()],
            &(re_signed_resp.responder_mldsa_pk.as_bytes().len() as u32).to_le_bytes(),
            re_signed_resp.responder_mldsa_pk.as_bytes(),
            &(re_signed_resp.ml_kem_ct.len() as u32).to_le_bytes(),
            &re_signed_resp.ml_kem_ct,
            &re_signed_resp.x25519_pk,
            &re_signed_resp.server_nonce,
        ],
    );
    re_signed_resp.signature = bob_kp
        .sign(
            full_hash.as_bytes(),
            &pq_transport_signing_context(testnet_id),
        )
        .expect("re-sign corrupted ct");

    let mut alice_implicit = state_implicit
        .complete(&re_signed_resp)
        .expect("FIPS 203 implicit rejection produces pseudorandom secret");
    assert_ne!(
        alice_implicit.session_id(),
        honest_bob_cipher.session_id(),
        "corrupted ML-KEM ciphertext must derive a different session_id and key"
    );
    let bob_frame = honest_bob_cipher
        .encrypt(b"secret payload")
        .expect("bob encrypt");
    assert_eq!(
        alice_implicit.decrypt(&bob_frame).unwrap_err(),
        CryptoError::VerificationFailed
    );
}

#[test]
fn pq_session_cipher_rejects_replay_reordering_wrong_session_and_tampered_aead_tag() {
    let chain_id = Network::Testnet.chain_id();
    let alice_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("alice kp");
    let bob_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("bob kp");

    let (init_state, init_msg) = PqInitiatorState::initiate(chain_id, &alice_kp).expect("init");
    let (resp_msg, mut bob) = respond_pq_handshake(chain_id, &bob_kp, &init_msg).expect("resp");
    let mut alice = init_state.complete(&resp_msg).expect("complete");

    let f0 = alice.encrypt(b"frame zero").expect("encrypt 0");
    let f1 = alice.encrypt(b"frame one").expect("encrypt 1");
    let f2 = alice.encrypt(b"frame two").expect("encrypt 2");

    // 1. Out-of-order delivery (seq 1 before seq 0) must fail without advancing rx_expected_seq.
    assert_eq!(bob.decrypt(&f1).unwrap_err(), CryptoError::VerificationFailed);
    assert_eq!(bob.rx_expected_seq(), 0);

    // 2. Wrong session_id (1-bit flip) must fail in constant time without advancing rx_expected_seq.
    let mut wrong_sid = f0.clone();
    wrong_sid.session_id.0[47] ^= 0x01;
    assert_eq!(
        bob.decrypt(&wrong_sid).unwrap_err(),
        CryptoError::VerificationFailed
    );
    assert_eq!(bob.rx_expected_seq(), 0);

    // 3. Tampered ciphertext body must fail AEAD verification without advancing rx_expected_seq.
    let mut tampered_body = f0.clone();
    tampered_body.ciphertext[0] ^= 0x40;
    assert_eq!(
        bob.decrypt(&tampered_body).unwrap_err(),
        CryptoError::VerificationFailed
    );
    assert_eq!(bob.rx_expected_seq(), 0);

    // 4. Tampered AEAD tag (final byte) must fail without advancing rx_expected_seq.
    let mut tampered_tag = f0.clone();
    let last_idx = tampered_tag.ciphertext.len() - 1;
    tampered_tag.ciphertext[last_idx] ^= 0x01;
    assert_eq!(
        bob.decrypt(&tampered_tag).unwrap_err(),
        CryptoError::VerificationFailed
    );
    assert_eq!(bob.rx_expected_seq(), 0);

    // 5. Truncated ciphertext shorter than the 16-byte GCM tag must fail cleanly.
    let truncated = PqEncryptedFrame {
        session_id: f0.session_id,
        seq: 0,
        ciphertext: vec![0u8; 8],
    };
    assert_eq!(
        bob.decrypt(&truncated).unwrap_err(),
        CryptoError::VerificationFailed
    );
    assert_eq!(bob.rx_expected_seq(), 0);

    // 6. Cross-direction reflection attack: Alice cannot decrypt her own outbound frame.
    assert_eq!(
        alice.decrypt(&f0).unwrap_err(),
        CryptoError::VerificationFailed
    );
    assert_eq!(alice.rx_expected_seq(), 0);

    // 7. Legitimate frame 0 still succeeds after all rejected invalid attempts.
    assert_eq!(bob.decrypt(&f0).expect("decrypt valid f0"), b"frame zero");
    assert_eq!(bob.rx_expected_seq(), 1);

    // 8. Replay of already-accepted frame 0 must be strictly rejected.
    assert_eq!(bob.decrypt(&f0).unwrap_err(), CryptoError::VerificationFailed);
    assert_eq!(bob.rx_expected_seq(), 1);

    // 9. Remaining ordered frames 1 and 2 succeed cleanly.
    assert_eq!(bob.decrypt(&f1).expect("decrypt valid f1"), b"frame one");
    assert_eq!(bob.decrypt(&f2).expect("decrypt valid f2"), b"frame two");
    assert_eq!(bob.rx_expected_seq(), 3);
}

#[tokio::test]
async fn two_libp2p_nodes_negotiate_hybrid_pq_tunnel_and_exchange_encrypted_payloads() {
    let chain_id = Network::Testnet.chain_id();
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    // Node A uses an explicit ML-DSA-87 transport identity keypair;
    // Node B uses default None (verifying automatic ephemeral ML-DSA-87 generation).
    let node_a_pq_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("node A PQ kp");
    let expected_addr_a = Address::from_public_key(node_a_pq_kp.public_key());

    let cfg_a = P2pConfig::new(chain_id, vec![tcp_ephemeral.clone()], vec![])
        .with_pq_identity_keypair(node_a_pq_kp);
    let cfg_b = P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]);

    let (handle_a, mut rx_a) = spawn_p2p(cfg_a).expect("spawn node A");
    let (handle_b, mut rx_b) = spawn_p2p(cfg_b).expect("spawn node B");

    assert_eq!(handle_a.local_pq_address(), expected_addr_a);
    let expected_addr_b = handle_b.local_pq_address();
    assert!(!expected_addr_b.is_zero());

    let mut pq_rx_a = handle_a.pq_events_subscribe();
    let mut pq_rx_b = handle_b.pq_events_subscribe();

    let addr_a = wait_for_listen_addr(&mut rx_a).await;
    let _addr_b = wait_for_listen_addr(&mut rx_b).await;

    let peer_a = handle_a.local_peer_id();
    let peer_b = handle_b.local_peer_id();

    handle_b
        .dial(addr_a)
        .await
        .expect("node B dials node A");

    wait_for_peer_connected(&mut rx_a, peer_b).await;
    wait_for_peer_connected(&mut rx_b, peer_a).await;

    assert_eq!(handle_a.pq_session_count(), 0);
    assert_eq!(handle_b.pq_session_count(), 0);

    // Initiate real ML-KEM-1024 + X25519 + ML-DSA-87 handshake over localhost libp2p.
    handle_b
        .establish_pq_session(peer_a)
        .await
        .expect("initiate PQ handshake B -> A");

    let (sid_a, sid_b) = timeout(TEST_TIMEOUT, async {
        let mut established_a: Option<Hash384> = None;
        let mut established_b: Option<Hash384> = None;
        while established_a.is_none() || established_b.is_none() {
            tokio::select! {
                Ok(ev) = pq_rx_a.recv() => {
                    if let PqEvent::SessionEstablished { peer, peer_address, session_id } = ev {
                        assert_eq!(peer, peer_b);
                        assert_eq!(peer_address, expected_addr_b);
                        established_a = Some(session_id);
                    }
                }
                Ok(ev) = pq_rx_b.recv() => {
                    if let PqEvent::SessionEstablished { peer, peer_address, session_id } = ev {
                        assert_eq!(peer, peer_a);
                        assert_eq!(peer_address, expected_addr_a);
                        established_b = Some(session_id);
                    }
                }
                _ = rx_a.recv() => {}
                _ = rx_b.recv() => {}
            }
        }
        (
            established_a.expect("node A established"),
            established_b.expect("node B established"),
        )
    })
    .await
    .expect("timed out negotiating hybrid PQ tunnel");

    assert_eq!(sid_a, sid_b, "both nodes must agree on identical session_id");
    assert!(!sid_a.is_zero());
    assert_eq!(handle_a.pq_session_count(), 1);
    assert_eq!(handle_b.pq_session_count(), 1);

    // Send a burst of 3 AES-256-GCM frames B -> A (verifying strict ordered queuing)
    // and 2 encrypted replies A -> B.
    let b_to_a_payloads = vec![
        b"pq-frame-0: hello from initiator".to_vec(),
        b"pq-frame-1: post-quantum state sync chunk".to_vec(),
        vec![0xE1u8; 32 * 1024],
    ];
    for payload in &b_to_a_payloads {
        handle_b
            .send_pq_encrypted(peer_a, payload.clone())
            .await
            .expect("send B -> A encrypted");
    }

    let a_to_b_payloads = vec![
        b"pq-reply-0: responder ack over AES-256-GCM".to_vec(),
        b"pq-reply-1: hybrid ML-KEM-1024 + X25519 tunnel active".to_vec(),
    ];
    for payload in &a_to_b_payloads {
        handle_a
            .send_pq_encrypted(peer_b, payload.clone())
            .await
            .expect("send A -> B encrypted");
    }

    let (received_at_a, received_at_b) = timeout(TEST_TIMEOUT, async {
        let mut got_a: Vec<Vec<u8>> = Vec::new();
        let mut got_b: Vec<Vec<u8>> = Vec::new();
        while got_a.len() < b_to_a_payloads.len() || got_b.len() < a_to_b_payloads.len() {
            tokio::select! {
                res = pq_rx_a.recv() => {
                    match res {
                        Ok(PqEvent::EncryptedMessage { from, session_id, payload }) => {
                            assert_eq!(from, peer_b);
                            assert_eq!(session_id, sid_a);
                            got_a.push(payload);
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) => panic!("pq_rx_a closed"),
                        Err(broadcast::error::RecvError::Lagged(n)) => panic!("pq_rx_a lagged {n}"),
                    }
                }
                res = pq_rx_b.recv() => {
                    match res {
                        Ok(PqEvent::EncryptedMessage { from, session_id, payload }) => {
                            assert_eq!(from, peer_a);
                            assert_eq!(session_id, sid_b);
                            got_b.push(payload);
                        }
                        Ok(_) => {}
                        Err(broadcast::error::RecvError::Closed) => panic!("pq_rx_b closed"),
                        Err(broadcast::error::RecvError::Lagged(n)) => panic!("pq_rx_b lagged {n}"),
                    }
                }
                _ = rx_a.recv() => {}
                _ = rx_b.recv() => {}
            }
        }
        (got_a, got_b)
    })
    .await
    .expect("timed out exchanging encrypted payloads over hybrid PQ tunnel");

    assert_eq!(received_at_a, b_to_a_payloads);
    assert_eq!(received_at_b, a_to_b_payloads);
    assert_eq!(handle_a.pq_session_count(), 1);
    assert_eq!(handle_b.pq_session_count(), 1);

    // Shutting down Node B must clear Node A's active PQ session counter on disconnect.
    handle_b.shutdown().await.expect("shutdown node B");

    let deadline = Instant::now() + Duration::from_secs(10);
    while handle_a.pq_session_count() != 0 {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for node A to zeroize/evict disconnected PQ session"
        );
        while rx_a.try_recv().is_ok() {}
        sleep(Duration::from_millis(20)).await;
    }

    handle_a.shutdown().await.expect("shutdown node A");
}

#[tokio::test]
async fn forged_pq_handshake_and_corrupted_frame_trigger_automatic_strike_and_ban() {
    let chain_id = Network::Testnet.chain_id();
    let tcp_ephemeral: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().expect("valid multiaddr");

    // Honest node with a 2-strike ban threshold.
    let cfg_honest =
        P2pConfig::new(chain_id, vec![tcp_ephemeral], vec![]).with_max_peer_strikes(2);
    let (honest_handle, mut honest_rx) = spawn_p2p(cfg_honest).expect("spawn honest node");
    let honest_addr = wait_for_listen_addr(&mut honest_rx).await;
    let honest_peer_id = honest_handle.local_peer_id();

    // Raw attacker Swarm speaking `/eleva/v1/pq/1.0.0` directly.
    let mut attacker_swarm = SwarmBuilder::with_new_identity()
        .with_tokio()
        .with_tcp(
            libp2p::tcp::Config::default().nodelay(true),
            libp2p::noise::Config::new,
            libp2p::yamux::Config::default,
        )
        .expect("attacker tcp")
        .with_behaviour(|_| {
            request_response::Behaviour::with_codec(
                ElevaPqCodec,
                [(
                    StreamProtocol::new(PQ_TRANSPORT_PROTOCOL),
                    ProtocolSupport::Full,
                )],
                request_response::Config::default(),
            )
        })
        .expect("attacker behaviour")
        .build();
    let attacker_peer_id = *attacker_swarm.local_peer_id();

    attacker_swarm.dial(honest_addr).expect("attacker dial");

    // Build a forged PqHandshakeInit (valid structure, tampered X25519 public key).
    let attacker_kp = KeyPair::generate(SignatureAlgorithm::MlDsa87).expect("attacker kp");
    let (_st, mut forged_init) =
        PqInitiatorState::initiate(chain_id, &attacker_kp).expect("init");
    forged_init.x25519_pk[0] ^= 0xFF;
    let forged_init_bytes = forged_init.to_bytes().expect("forged init wire");
    // Sanity check it decodes structurally so the honest node reaches signature verification.
    assert!(PqHandshakeInit::from_bytes(&forged_init_bytes).is_ok());

    let mut sent_strike_1 = false;
    let mut sent_strike_2 = false;
    let mut saw_error_response = false;
    let mut saw_banned = false;

    timeout(TEST_TIMEOUT, async {
        while !saw_banned {
            tokio::select! {
                ev = attacker_swarm.select_next_some() => {
                    match ev {
                        SwarmEvent::ConnectionEstablished { peer_id, .. } if peer_id == honest_peer_id && !sent_strike_1 => {
                            // Strike 1: forged PQ handshake init.
                            attacker_swarm
                                .behaviour_mut()
                                .send_request(&honest_peer_id, PqTransportRequest::HandshakeInit(forged_init_bytes.clone()));
                            sent_strike_1 = true;
                        }
                        SwarmEvent::Behaviour(request_response::Event::Message {
                            message: request_response::Message::Response { response, .. },
                            ..
                        }) => {
                            assert!(
                                matches!(response, PqTransportResponse::Error(_)),
                                "forged PQ request must receive PqTransportResponse::Error, got {response:?}"
                            );
                            saw_error_response = true;
                            if !sent_strike_2 {
                                // Strike 2: forged encrypted frame without a session.
                                attacker_swarm.behaviour_mut().send_request(
                                    &honest_peer_id,
                                    PqTransportRequest::EncryptedFrame {
                                        session_id: Hash384([0xAB; 48]),
                                        seq: 0,
                                        ciphertext: vec![0xDE; 32],
                                    },
                                );
                                sent_strike_2 = true;
                            }
                        }
                        _ => {}
                    }
                }
                Some(ev) = honest_rx.recv() => {
                    if let P2pEvent::PeerBanned { peer, .. } = ev {
                        assert_eq!(peer, attacker_peer_id);
                        saw_banned = true;
                    }
                }
            }
        }
    })
    .await
    .expect("timed out waiting for honest node to ban attacker after 2 PQ strikes");

    assert!(saw_error_response);
    assert_eq!(honest_handle.banned_peers_count(), 1);
    assert_eq!(honest_handle.pq_session_count(), 0);

    honest_handle.shutdown().await.expect("shutdown honest node");
}
