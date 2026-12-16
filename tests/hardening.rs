//! Keys and signatures that verify under a plain check and prove nothing.

mod common;

use coqui_peer::{Handshake, Method, PeerId, TrustStore};
use coqui_peer_ssh::ssh_key::PublicKey;
use coqui_peer_ssh::{Error, Identity, Ssh, Trust};
use sha2::{Digest as _, Sha512};

use common::{Kind, identity};

fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn ed25519_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut blob = Vec::new();
    string(&mut blob, b"ssh-ed25519");
    string(&mut blob, key);
    blob
}

fn ed25519_signature(signature: &[u8; 64]) -> Vec<u8> {
    let mut blob = Vec::new();
    string(&mut blob, b"ssh-ed25519");
    string(&mut blob, signature);
    blob
}

fn offer(nonce: &[u8; 32], key_blob: &[u8]) -> Vec<u8> {
    let mut message = vec![1, 1];
    message.extend_from_slice(nonce);
    string(&mut message, key_blob);
    message
}

fn answer(nonce: &[u8; 32], key_blob: &[u8], signature_blob: &[u8]) -> Vec<u8> {
    let mut message = vec![1, 2];
    message.extend_from_slice(nonce);
    string(&mut message, key_blob);
    string(&mut message, signature_blob);
    message
}

fn confirm(signature_blob: &[u8]) -> Vec<u8> {
    let mut message = vec![1, 3];
    string(&mut message, signature_blob);
    message
}

/// The bytes a responder signs, as `PROTOCOL.md` lays them out.
fn responder_transcript(
    nonce_initiator: &[u8; 32],
    nonce_responder: &[u8; 32],
    key_initiator: &[u8],
    key_responder: &[u8],
) -> Vec<u8> {
    let mut out = b"coqui-peer-ssh v1".to_vec();
    out.push(2);
    out.extend_from_slice(nonce_initiator);
    out.extend_from_slice(nonce_responder);
    string(&mut out, key_initiator);
    string(&mut out, key_responder);
    string(&mut out, b"");
    out
}

const fn hex32(text: &str) -> [u8; 32] {
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let mut at = 0;
    while at < 32 {
        out[at] = (nibble(bytes[2 * at]) << 4) | nibble(bytes[2 * at + 1]);
        at += 1;
    }
    out
}

const fn nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        _ => panic!("not hex"),
    }
}

/// Encodings of the points of order 1, 2 and 8, and a second encoding of the neutral point.
const NEUTRAL: [u8; 32] = hex32("0100000000000000000000000000000000000000000000000000000000000000");
const ORDER_2: [u8; 32] = hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
const ORDER_8: [u8; 32] = hex32("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05");
const NEUTRAL_NON_CANONICAL: [u8; 32] =
    hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
const WEAK: [[u8; 32]; 4] = [NEUTRAL, ORDER_2, ORDER_8, NEUTRAL_NON_CANONICAL];

/// A signature with `R` the neutral point and `S` zero: it verifies, under a plain check, for a
/// small-order key and any message whose challenge is a multiple of the key's order.
fn trivial_signature() -> [u8; 64] {
    let mut signature = [0u8; 64];
    signature[0] = 1;
    signature
}

#[test]
fn a_small_order_key_in_an_offer_is_refused() {
    let server = identity(Kind::Ed25519);
    let listening = Ssh::builder(server)
        .initiators(Trust::asked(|_, _, _| true))
        .build();
    for key in WEAK {
        let mut handshake = listening.respond(None).unwrap();
        let result = handshake.receive(&offer(&[7; 32], &ed25519_blob(&key)));
        assert!(matches!(result, Err(Error::Malformed)), "{key:02x?}");
        assert!(handshake.transmit().is_err(), "nothing is signed for it");
    }
}

/// The attack: a responder with a small-order key whose signature verifies over this run's
/// transcript. The initiator pins the key, so only the proof stands in the way.
#[test]
fn a_small_order_key_that_verifies_is_not_a_proof() {
    for key in WEAK {
        let client = identity(Kind::Ed25519);
        let key_blob = ed25519_blob(&key);
        let dialing = Ssh::builder(client.clone())
            .responders(Trust::pinned([PeerId::of(&key_blob)]))
            .build();
        let mut handshake = dialing.initiate().unwrap();
        let first = handshake.transmit().unwrap().unwrap();
        let nonce_initiator: [u8; 32] = first[2..34].try_into().unwrap();
        // For a key of order 8 the signature verifies when the challenge is a multiple of 8, so
        // the attacker grinds its nonce; for the others every nonce works.
        let mut nonce_responder = [9u8; 32];
        let forged = loop {
            let signed = responder_transcript(
                &nonce_initiator,
                &nonce_responder,
                client.wire_key(),
                &key_blob,
            );
            let mut hash = Sha512::new();
            hash.update(&trivial_signature()[..32]);
            hash.update(key);
            hash.update(&signed);
            if hash.finalize()[0] & 7 == 0 {
                break answer(
                    &nonce_responder,
                    &key_blob,
                    &ed25519_signature(&trivial_signature()),
                );
            }
            nonce_responder[0] = nonce_responder[0].wrapping_add(1);
        };
        let result = handshake.receive(&forged);
        assert!(result.is_err(), "{key:02x?} was taken as a proof");
        assert!(handshake.finish().is_err());
    }
}

#[test]
fn a_small_order_key_is_never_recorded_as_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let store = TrustStore::open(dir.path()).unwrap();
    let listening = Ssh::builder(identity(Kind::Ed25519))
        .initiators(Trust::Store(store.clone()))
        .build();
    let key_blob = ed25519_blob(&NEUTRAL);
    let mut handshake = listening.respond(None).unwrap();
    let first = handshake.receive(&offer(&[7; 32], &key_blob));
    if first.is_ok() {
        let _ = handshake.receive(&confirm(&ed25519_signature(&trivial_signature())));
    }
    assert!(
        store.waiting().unwrap().is_empty(),
        "a proof-less key was queued"
    );
    assert!(first.is_err());
}

#[test]
fn an_identity_with_a_small_order_key_is_refused() {
    for key in WEAK {
        let public = PublicKey::from_bytes(&ed25519_blob(&key)).unwrap();
        let result = Identity::with_signer(public, |_, _| Err(Error::Signer));
        assert!(matches!(result, Err(Error::Key)), "{key:02x?}");
    }
}
