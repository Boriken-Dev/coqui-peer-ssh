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

/// Message `index` of a run with the string that ends it (a signature) given one more byte.
fn with_trailing_byte(mut message: Vec<u8>) -> Vec<u8> {
    let tail = message.len() - 4 - 83;
    assert_eq!(
        u32::from_be_bytes(message[tail..tail + 4].try_into().unwrap()),
        83
    );
    message[tail..tail + 4].copy_from_slice(&84u32.to_be_bytes());
    message.push(0);
    message
}

#[test]
fn a_signature_with_bytes_after_it_is_refused() {
    use common::{pinned_pair, run_handshakes};
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, listening) = pinned_pair(&client, &server);
    for index in [1, 2] {
        let outcome = run_handshakes(
            dialing.initiate().unwrap(),
            listening.respond(None).unwrap(),
            |at, message| {
                if at == index {
                    with_trailing_byte(message)
                } else {
                    message
                }
            },
        );
        let refused = if index == 1 {
            &outcome.dialer
        } else {
            &outcome.listener
        };
        assert!(
            matches!(refused, Err(Error::Malformed)),
            "message {index}: {outcome:?}"
        );
    }
}

fn read_string(bytes: &[u8]) -> (&[u8], &[u8]) {
    let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    (&bytes[4..4 + length], &bytes[4 + length..])
}

/// Message 2 of an ECDSA run with `r` of its signature written with a redundant leading zero.
fn with_padded_r(message: Vec<u8>) -> Vec<u8> {
    let (head, rest) = message.split_at(2 + 32);
    let (key, rest) = read_string(rest);
    let (signature, end) = read_string(rest);
    assert!(end.is_empty());
    let (algorithm, rest) = read_string(signature);
    let (data, end) = read_string(rest);
    assert!(end.is_empty());
    let (r, rest) = read_string(data);
    let (s, end) = read_string(rest);
    assert!(end.is_empty());
    let mut padded_r = vec![0u8];
    padded_r.extend_from_slice(r);
    let mut data = Vec::new();
    string(&mut data, &padded_r);
    string(&mut data, s);
    let mut signature = Vec::new();
    string(&mut signature, algorithm);
    string(&mut signature, &data);
    let mut out = head.to_vec();
    string(&mut out, key);
    string(&mut out, &signature);
    out
}

#[test]
fn a_signature_written_another_way_is_refused() {
    use common::{pinned_pair, run_handshakes};
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::EcdsaNistP256));
    let (dialing, listening) = pinned_pair(&client, &server);
    let honest = run_handshakes(
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
        |_, message| message,
    );
    assert!(honest.dialer.is_ok());
    let outcome = run_handshakes(
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
        |at, message| {
            if at == 1 {
                with_padded_r(message)
            } else {
                message
            }
        },
    );
    assert!(
        matches!(outcome.dialer, Err(Error::Malformed)),
        "{outcome:?}"
    );
}

/// The key of an ECDSA identity written with its point compressed: the same key, a second id.
fn compressed(identity: &Identity) -> Vec<u8> {
    let (algorithm, rest) = read_string(identity.wire_key());
    let (curve, rest) = read_string(rest);
    let (point, end) = read_string(rest);
    assert!(end.is_empty() && point.len() == 65 && point[0] == 4);
    let mut short = vec![2 + (point[64] & 1)];
    short.extend_from_slice(&point[1..33]);
    let mut blob = Vec::new();
    string(&mut blob, algorithm);
    string(&mut blob, curve);
    string(&mut blob, &short);
    blob
}

#[test]
fn a_compressed_ecdsa_point_is_refused() {
    let key = identity(Kind::EcdsaNistP256);
    let blob = compressed(&key);
    assert_ne!(blob, key.wire_key());
    let listening = Ssh::builder(identity(Kind::Ed25519))
        .initiators(Trust::asked(|_, _, _| true))
        .build();
    let mut handshake = listening.respond(None).unwrap();
    assert!(matches!(
        handshake.receive(&offer(&[7; 32], &blob)),
        Err(Error::Malformed)
    ));
    let public = PublicKey::from_bytes(&blob).unwrap();
    assert!(matches!(
        Identity::with_signer(public, |_, _| Err(Error::Signer)),
        Err(Error::Key)
    ));
}

#[test]
fn a_message_over_the_limit_or_declaring_an_impossible_field_is_refused() {
    use coqui_peer_ssh::MAX_HANDSHAKE_MESSAGE;

    let listening = Ssh::builder(identity(Kind::Ed25519))
        .initiators(Trust::asked(|_, _, _| true))
        .build();
    let honest = offer(&[7; 32], identity(Kind::Ed25519).wire_key());
    // One byte over the limit, whatever it holds.
    let mut huge = honest.clone();
    huge.resize(MAX_HANDSHAKE_MESSAGE + 1, 0);
    // A string that declares 4 GiB but holds nothing.
    let mut declared = vec![1, 1];
    declared.extend_from_slice(&[7; 32]);
    declared.extend_from_slice(&u32::MAX.to_be_bytes());
    for bad in [huge, declared] {
        let mut handshake = listening.respond(None).unwrap();
        assert!(matches!(handshake.receive(&bad), Err(Error::Malformed)));
    }
    let mut handshake = listening.respond(None).unwrap();
    handshake.receive(&honest).unwrap();
}

/// A signature in the SHA-1 form, `ssh-rsa`, never verifies here: it is not an algorithm of this
/// crate, so the answer is refused as one it cannot check.
#[test]
fn an_ssh_rsa_sha1_signature_is_refused() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Rsa2048));
    let dialing = Ssh::builder(client)
        .responders(Trust::asked(|_, _, _| true))
        .build();
    let mut handshake = dialing.initiate().unwrap();
    let _ = handshake.transmit().unwrap();
    let mut signature = Vec::new();
    string(&mut signature, b"ssh-rsa");
    string(&mut signature, &[0x55; 256]);
    let result = handshake.receive(&answer(&[5; 32], server.wire_key(), &signature));
    assert!(matches!(result, Err(Error::UnknownAlgorithm)), "{result:?}");
}

/// `rsa-sha2-512` is not in the default profile, and a profile that names it accepts it.
#[test]
fn a_profile_that_lists_rsa_sha2_512_accepts_it() {
    use coqui_peer_ssh::ssh_key::HashAlg;
    use coqui_peer_ssh::ssh_key::private::KeypairData;
    use coqui_peer_ssh::{Algorithm, Profile};
    use signature::Signer as _;

    let (client, key) = (identity(Kind::Ed25519), common::private_key(Kind::Rsa2048));
    let server = Identity::from_private_key(key.clone()).unwrap();
    let KeypairData::Rsa(pair) = key.key_data() else {
        panic!("an RSA key");
    };
    let sign = |message: &[u8]| {
        let signature = (pair, Some(HashAlg::Sha512)).try_sign(message).unwrap();
        Vec::<u8>::try_from(signature).unwrap()
    };
    let with_profile = |profile: Profile| {
        let dialing = Ssh::builder(client.clone())
            .responders(Trust::pinned([server.peer_id()]))
            .profile(profile)
            .build();
        let mut handshake = dialing.initiate().unwrap();
        let first = handshake.transmit().unwrap().unwrap();
        let nonce_initiator: [u8; 32] = first[2..34].try_into().unwrap();
        let signed = responder_transcript(
            &nonce_initiator,
            &[6; 32],
            client.wire_key(),
            server.wire_key(),
        );
        let received = handshake.receive(&answer(&[6; 32], server.wire_key(), &sign(&signed)));
        (received, handshake)
    };

    let (default, _) = with_profile(Profile::default());
    let Err(Error::OutsideProfile(outside)) = default else {
        panic!("the default profile took rsa-sha2-512");
    };
    assert_eq!(outside.value, "rsa-sha2-512");

    let mut profile = Profile::named("with-sha512");
    profile.algorithms = vec![Algorithm::Ed25519, Algorithm::RsaSha512];
    let (accepted, mut handshake) = with_profile(profile);
    accepted.unwrap();
    assert!(handshake.transmit().unwrap().is_some());
    assert!(handshake.is_complete());
}
