//! Exchanges recorded as text and read back: the bytes of every message, from fixed keys and
//! nonces, for each key type, with and without a purpose and a channel binding, and what a peer
//! that receives them concludes.

mod common;

use coqui_peer::{Handshake, Method, Random};
use coqui_peer_ssh::ssh_key::PrivateKey;
use coqui_peer_ssh::ssh_key::private::{Ed25519Keypair, KeypairData};
use coqui_peer_ssh::{Error, Identity, Ssh, SshHandshake, Trust};
use serde_json::{Value, json};

use common::{Kind, run_handshakes};

struct Spec {
    file: &'static str,
    kind: Kind,
    purpose: Option<&'static [u8]>,
    binding: Option<&'static [u8]>,
}

/// The recorded exchanges. Each file holds both sides' test keys as hex, so a replay needs no key
/// generation, and the exact bytes of the three messages.
const SPECS: [Spec; 4] = [
    Spec {
        file: "exchange.json",
        kind: Kind::Ed25519,
        purpose: None,
        binding: None,
    },
    Spec {
        file: "exchange_bound.json",
        kind: Kind::Ed25519,
        purpose: Some(b"example.org file sync"),
        binding: Some(b"a TLS exporter value, 32 bytes of it"),
    },
    Spec {
        file: "exchange_ecdsa.json",
        kind: Kind::EcdsaNistP256,
        purpose: None,
        binding: None,
    },
    Spec {
        file: "exchange_rsa.json",
        kind: Kind::Rsa2048,
        purpose: None,
        binding: None,
    },
];

fn path(file: &str) -> String {
    format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"))
}

// Fixed inputs: the nonces are what each side's random source yields, and the seeds make the
// Ed25519 keys.
const INITIATOR_SEED: [u8; 32] = [0x11; 32];
const RESPONDER_SEED: [u8; 32] = [0x22; 32];
const INITIATOR_NONCE: [u8; 32] = [0xa1; 32];
const RESPONDER_NONCE: [u8; 32] = [0xb2; 32];

fn fixed(bytes: [u8; 32]) -> Random {
    Random::from_fn(move |out| {
        out.copy_from_slice(&bytes);
        Ok(())
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn recorded(file: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path(file)).expect("a recorded exchange"))
        .unwrap()
}

fn ed25519(seed: &[u8; 32]) -> PrivateKey {
    PrivateKey::new(KeypairData::from(Ed25519Keypair::from_seed(seed)), "").unwrap()
}

/// Both sides' private keys: the recorded ones when the file exists, else new (Ed25519 from the
/// fixed seeds, the others random, so that regenerating once fixes them).
fn private_keys(spec: &Spec) -> (PrivateKey, PrivateKey) {
    if let Ok(text) = std::fs::read_to_string(path(spec.file)) {
        let vectors: Value = serde_json::from_str(&text).unwrap();
        let key = |side: &str| {
            vectors[side]["private_key"]
                .as_str()
                .map(|key| PrivateKey::from_bytes(&unhex(key)).unwrap())
        };
        if let (Some(initiator), Some(responder)) = (key("initiator"), key("responder")) {
            return (initiator, responder);
        }
    }
    match spec.kind {
        Kind::Ed25519 => (ed25519(&INITIATOR_SEED), ed25519(&RESPONDER_SEED)),
        kind => (common::private_key(kind), common::private_key(kind)),
    }
}

struct Setup {
    initiator: Identity,
    responder: Identity,
    dialing: Ssh,
    listening: Ssh,
}

fn setup(spec: &Spec) -> Setup {
    setup_with(spec, private_keys(spec))
}

fn setup_with(spec: &Spec, keys: (PrivateKey, PrivateKey)) -> Setup {
    let (initiator, responder) = keys;
    let (initiator, responder) = (
        Identity::from_private_key(initiator).unwrap(),
        Identity::from_private_key(responder).unwrap(),
    );
    let mut dialing = Ssh::builder(initiator.clone())
        .responders(Trust::pinned([responder.peer_id()]))
        .random(fixed(INITIATOR_NONCE));
    let mut listening = Ssh::builder(responder.clone())
        .initiators(Trust::pinned([initiator.peer_id()]))
        .random(fixed(RESPONDER_NONCE));
    if let Some(purpose) = spec.purpose {
        dialing = dialing.purpose(purpose);
        listening = listening.purpose(purpose);
    }
    Setup {
        initiator,
        responder,
        dialing: dialing.build(),
        listening: listening.build(),
    }
}

fn bound(handshake: SshHandshake, binding: Option<&[u8]>) -> SshHandshake {
    match binding {
        Some(binding) => handshake.bind(binding).unwrap(),
        None => handshake,
    }
}

fn record(spec: &Spec) -> Value {
    let keys = private_keys(spec);
    let Setup {
        initiator,
        responder,
        dialing,
        listening,
    } = setup_with(spec, keys.clone());
    let (initiator_key, responder_key) = keys;
    let mut messages = Vec::new();
    let outcome = run_handshakes(
        bound(dialing.initiate().unwrap(), spec.binding),
        bound(listening.respond(None).unwrap(), spec.binding),
        |_, message| {
            messages.push(hex(&message));
            message
        },
    );
    assert!(
        outcome.dialer.is_ok() && outcome.listener.is_ok(),
        "{outcome:?}"
    );
    json!({
        "description": format!("One {} exchange of coqui-peer-ssh v1: three messages, initiator, responder, initiator. The private keys are test keys.", initiator.public_key().algorithm()),
        "purpose": spec.purpose.map(hex),
        "binding": spec.binding.map(hex),
        "initiator": {
            "private_key": hex(&initiator_key.to_bytes().unwrap()),
            "nonce": hex(&INITIATOR_NONCE),
            "key": hex(initiator.wire_key()),
            "id": initiator.peer_id().to_string(),
        },
        "responder": {
            "private_key": hex(&responder_key.to_bytes().unwrap()),
            "nonce": hex(&RESPONDER_NONCE),
            "key": hex(responder.wire_key()),
            "id": responder.peer_id().to_string(),
        },
        "messages": messages,
    })
}

fn messages(vectors: &Value) -> Vec<Vec<u8>> {
    vectors["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| unhex(message.as_str().unwrap()))
        .collect()
}

/// `cargo test --test vectors -- --ignored regenerate` rewrites the files. The private keys of a
/// file that exists are kept, so only a change of the wire changes a file.
#[test]
#[ignore = "writes tests/vectors/*.json"]
fn regenerate() {
    for spec in &SPECS {
        let mut text = serde_json::to_string_pretty(&record(spec)).unwrap();
        text.push('\n');
        std::fs::write(path(spec.file), text).unwrap();
    }
}

#[test]
fn the_recorded_exchange_is_what_the_code_makes() {
    for spec in &SPECS {
        assert_eq!(recorded(spec.file), record(spec), "{}", spec.file);
    }
}

#[test]
fn the_recorded_keys_have_the_recorded_ids_and_encodings() {
    for spec in &SPECS {
        let Setup {
            initiator,
            responder,
            ..
        } = setup(spec);
        let vectors = recorded(spec.file);
        for (side, identity) in [("initiator", &initiator), ("responder", &responder)] {
            assert_eq!(vectors[side]["id"], identity.peer_id().to_string());
            assert_eq!(
                unhex(vectors[side]["key"].as_str().unwrap()),
                identity.wire_key()
            );
            assert_eq!(identity.algorithm().name(), expected_algorithm(spec.kind));
        }
    }
}

fn expected_algorithm(kind: Kind) -> &'static str {
    match kind {
        Kind::Ed25519 => "ssh-ed25519",
        Kind::EcdsaNistP256 => "ecdsa-sha2-nistp256",
        Kind::Rsa2048 => "rsa-sha2-256",
    }
}

fn string(bytes: &[u8]) -> (&[u8], &[u8]) {
    let length = u32::from_be_bytes(bytes[..4].try_into().unwrap()) as usize;
    (&bytes[4..4 + length], &bytes[4 + length..])
}

#[test]
fn the_recorded_messages_have_the_documented_layout() {
    for spec in &SPECS {
        let vectors = recorded(spec.file);
        // The purpose and the binding are signed and not sent: they are in the file and in no
        // message.
        assert_eq!(
            vectors["purpose"].as_str().map(unhex).as_deref(),
            spec.purpose
        );
        assert_eq!(
            vectors["binding"].as_str().map(unhex).as_deref(),
            spec.binding
        );
        let messages = messages(&vectors);
        assert_eq!(messages.len(), 3);
        for hidden in [spec.purpose, spec.binding].into_iter().flatten() {
            for message in &messages {
                assert!(!message.windows(hidden.len()).any(|window| window == hidden));
            }
        }
        let initiator_key = unhex(vectors["initiator"]["key"].as_str().unwrap());
        let responder_key = unhex(vectors["responder"]["key"].as_str().unwrap());
        // Offer: version 1, tag 1, nonce, string key.
        let mut offer = vec![1, 1];
        offer.extend_from_slice(&INITIATOR_NONCE);
        offer.extend_from_slice(&(initiator_key.len() as u32).to_be_bytes());
        offer.extend_from_slice(&initiator_key);
        assert_eq!(messages[0], offer);
        // Answer: version 1, tag 2, nonce, string key, string signature blob.
        assert_eq!(messages[1][..2], [1, 2]);
        assert_eq!(messages[1][2..34], RESPONDER_NONCE);
        let (key, rest) = string(&messages[1][34..]);
        assert_eq!(key, responder_key);
        let (signature, end) = string(rest);
        assert!(end.is_empty());
        let (algorithm, _) = string(signature);
        assert_eq!(algorithm, expected_algorithm(spec.kind).as_bytes());
        // Confirm: version 1, tag 3, string signature blob.
        assert_eq!(messages[2][..2], [1, 3]);
        let (signature, end) = string(&messages[2][2..]);
        assert!(end.is_empty());
        assert_eq!(
            string(signature).0,
            expected_algorithm(spec.kind).as_bytes()
        );
    }
}

#[test]
fn a_responder_that_is_sent_the_recorded_messages_concludes_with_the_recorded_peer() {
    for spec in &SPECS {
        let Setup {
            initiator,
            listening,
            ..
        } = setup(spec);
        let messages = messages(&recorded(spec.file));
        let mut handshake = bound(listening.respond(None).unwrap(), spec.binding);
        handshake.receive(&messages[0]).unwrap();
        assert_eq!(handshake.transmit().unwrap().unwrap(), messages[1]);
        assert!(handshake.transmit().unwrap().is_none());
        handshake.receive(&messages[2]).unwrap();
        let established = handshake.finish().unwrap();
        assert_eq!(established.peer, initiator.peer_id(), "{}", spec.file);
        assert_eq!(established.session.bound, spec.binding.is_some());
    }
}

#[test]
fn an_initiator_that_is_sent_the_recorded_answer_sends_the_recorded_confirmation() {
    for spec in &SPECS {
        let Setup {
            responder, dialing, ..
        } = setup(spec);
        let messages = messages(&recorded(spec.file));
        let mut handshake = bound(dialing.initiate().unwrap(), spec.binding);
        assert_eq!(handshake.transmit().unwrap().unwrap(), messages[0]);
        handshake.receive(&messages[1]).unwrap();
        assert_eq!(handshake.transmit().unwrap().unwrap(), messages[2]);
        assert_eq!(handshake.finish().unwrap().peer, responder.peer_id());
    }
}

#[test]
fn a_recorded_message_with_a_nonce_of_another_run_does_not_verify() {
    for spec in &SPECS {
        let Setup {
            initiator,
            responder,
            ..
        } = setup(spec);
        let vectors = recorded(spec.file);
        let messages = messages(&vectors);
        // The same offer to a responder that draws another nonce: the recorded confirmation
        // signs the recorded responder nonce, so it does not verify.
        let mut other = Ssh::builder(responder)
            .initiators(Trust::pinned([initiator.peer_id()]))
            .random(fixed([0xc3; 32]));
        if let Some(purpose) = spec.purpose {
            other = other.purpose(purpose);
        }
        let mut handshake = bound(other.build().respond(None).unwrap(), spec.binding);
        handshake.receive(&messages[0]).unwrap();
        assert!(
            matches!(handshake.receive(&messages[2]), Err(Error::BadProof)),
            "{}",
            spec.file
        );
    }
}

/// An answer recorded in one run is of no use to an initiator that drew another nonce: it signs
/// the nonce of the run it was made for.
#[test]
fn a_recorded_answer_does_not_verify_for_a_new_initiator() {
    for spec in &SPECS {
        let Setup {
            initiator,
            responder,
            ..
        } = setup(spec);
        let messages = messages(&recorded(spec.file));
        let mut other = Ssh::builder(initiator)
            .responders(Trust::pinned([responder.peer_id()]))
            .random(fixed([0xd4; 32]));
        if let Some(purpose) = spec.purpose {
            other = other.purpose(purpose);
        }
        let mut handshake = bound(other.build().initiate().unwrap(), spec.binding);
        let _ = handshake.transmit().unwrap();
        assert!(
            matches!(handshake.receive(&messages[1]), Err(Error::BadProof)),
            "{}",
            spec.file
        );
    }
}

#[test]
fn the_bound_exchange_does_not_verify_without_its_purpose_or_its_binding() {
    let spec = &SPECS[1];
    let vectors = recorded(spec.file);
    let messages = messages(&vectors);
    let Setup {
        initiator,
        responder,
        ..
    } = setup(spec);
    for (purpose, binding) in [
        (Some(spec.purpose.unwrap()), None),
        (None, Some(spec.binding.unwrap())),
        (None, None),
        (Some(&b"another purpose"[..]), Some(spec.binding.unwrap())),
    ] {
        let mut builder = Ssh::builder(initiator.clone())
            .responders(Trust::pinned([responder.peer_id()]))
            .random(fixed(INITIATOR_NONCE));
        if let Some(purpose) = purpose {
            builder = builder.purpose(purpose);
        }
        let mut handshake = bound(builder.build().initiate().unwrap(), binding);
        assert_eq!(handshake.transmit().unwrap().unwrap(), messages[0]);
        assert!(
            matches!(handshake.receive(&messages[1]), Err(Error::BadProof)),
            "{purpose:?} {binding:?}"
        );
    }
}
