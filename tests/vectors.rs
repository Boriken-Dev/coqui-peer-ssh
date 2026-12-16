//! One ed25519 exchange, recorded as text and read back: the bytes of every message, from fixed
//! keys and nonces, and what a peer that receives them concludes.

mod common;

use coqui_peer::{Handshake, Method, Random};
use coqui_peer_ssh::{Error, Identity, Ssh, SshHandshake, Trust};
use serde_json::{Value, json};

use common::run_handshakes;

/// The recorded exchanges: with no channel binding, and with one.
const VARIANTS: [(&str, Option<&[u8]>); 2] = [
    ("exchange.json", None),
    (
        "exchange_bound.json",
        Some(b"a TLS exporter value, 32 bytes of it"),
    ),
];

fn path(file: &str) -> String {
    format!("{}/tests/vectors/{file}", env!("CARGO_MANIFEST_DIR"))
}

// Fixed inputs. The seeds are test keys; the nonces are what each side's random source yields.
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

fn start(method: &Ssh, binding: Option<&[u8]>) -> SshHandshake {
    let handshake = method.initiate().unwrap();
    match binding {
        Some(binding) => handshake.bind(binding).unwrap(),
        None => handshake,
    }
}

fn accept(method: &Ssh, binding: Option<&[u8]>) -> SshHandshake {
    let handshake = method.respond(None).unwrap();
    match binding {
        Some(binding) => handshake.bind(binding).unwrap(),
        None => handshake,
    }
}

fn methods() -> (Identity, Identity, Ssh, Ssh) {
    let initiator = Identity::generate_with(&fixed(INITIATOR_SEED)).unwrap();
    let responder = Identity::generate_with(&fixed(RESPONDER_SEED)).unwrap();
    let dialing = Ssh::builder(initiator.clone())
        .responders(Trust::pinned([responder.peer_id()]))
        .random(fixed(INITIATOR_NONCE))
        .build();
    let listening = Ssh::builder(responder.clone())
        .initiators(Trust::pinned([initiator.peer_id()]))
        .random(fixed(RESPONDER_NONCE))
        .build();
    (initiator, responder, dialing, listening)
}

fn record(binding: Option<&[u8]>) -> Value {
    let (initiator, responder, dialing, listening) = methods();
    let mut messages = Vec::new();
    let outcome = run_handshakes(
        start(&dialing, binding),
        accept(&listening, binding),
        |_, message| {
            messages.push(hex(&message));
            message
        },
    );
    assert!(outcome.dialer.is_ok() && outcome.listener.is_ok());
    json!({
        "description": "One ssh-ed25519 exchange of coqui-peer-ssh v1: three messages, initiator, responder, initiator.",
        "binding": binding.map(hex),
        "initiator": {
            "seed": hex(&INITIATOR_SEED),
            "nonce": hex(&INITIATOR_NONCE),
            "key": hex(initiator.wire_key()),
            "id": initiator.peer_id().to_string(),
        },
        "responder": {
            "seed": hex(&RESPONDER_SEED),
            "nonce": hex(&RESPONDER_NONCE),
            "key": hex(responder.wire_key()),
            "id": responder.peer_id().to_string(),
        },
        "messages": messages,
    })
}

fn recorded(file: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path(file)).expect("a recorded exchange"))
        .unwrap()
}

/// `cargo test --test vectors -- --ignored regenerate` rewrites the file.
#[test]
#[ignore = "writes tests/vectors/*.json"]
fn regenerate() {
    for (file, binding) in VARIANTS {
        let mut text = serde_json::to_string_pretty(&record(binding)).unwrap();
        text.push('\n');
        std::fs::write(path(file), text).unwrap();
    }
}

#[test]
fn the_recorded_exchange_is_what_the_code_makes() {
    for (file, binding) in VARIANTS {
        the_recorded_exchange_is_what_the_code_makes_in(file, binding);
    }
}

fn the_recorded_exchange_is_what_the_code_makes_in(file: &str, binding: Option<&[u8]>) {
    assert_eq!(recorded(file), record(binding));
}

#[test]
fn the_recorded_keys_have_the_recorded_ids_and_encodings() {
    for (file, binding) in VARIANTS {
        the_recorded_keys_have_the_recorded_ids_and_encodings_in(file, binding);
    }
}

fn the_recorded_keys_have_the_recorded_ids_and_encodings_in(file: &str, _binding: Option<&[u8]>) {
    let (initiator, responder, _, _) = methods();
    let vectors = recorded(file);
    for (side, identity) in [("initiator", &initiator), ("responder", &responder)] {
        assert_eq!(vectors[side]["id"], identity.peer_id().to_string());
        assert_eq!(
            unhex(vectors[side]["key"].as_str().unwrap()),
            identity.wire_key()
        );
    }
    // An ssh-ed25519 key's wire form: string "ssh-ed25519", string of 32 bytes.
    let key = unhex(vectors["initiator"]["key"].as_str().unwrap());
    assert_eq!(key.len(), 4 + 11 + 4 + 32);
    assert_eq!(&key[4..15], b"ssh-ed25519");
}

#[test]
fn the_recorded_messages_have_the_documented_layout() {
    for (file, binding) in VARIANTS {
        the_recorded_messages_have_the_documented_layout_in(file, binding);
    }
}

fn the_recorded_messages_have_the_documented_layout_in(file: &str, binding: Option<&[u8]>) {
    let vectors = recorded(file);
    // The binding is signed and not sent, so it is in the file and in no message.
    assert_eq!(vectors["binding"].as_str().map(unhex).as_deref(), binding);
    let messages: Vec<Vec<u8>> = vectors["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| unhex(message.as_str().unwrap()))
        .collect();
    let initiator_key = unhex(vectors["initiator"]["key"].as_str().unwrap());
    let responder_key = unhex(vectors["responder"]["key"].as_str().unwrap());
    // Offer: version 1, tag 1, nonce, string key.
    let mut offer = vec![1, 1];
    offer.extend_from_slice(&INITIATOR_NONCE);
    offer.extend_from_slice(&(initiator_key.len() as u32).to_be_bytes());
    offer.extend_from_slice(&initiator_key);
    assert_eq!(messages[0], offer);
    // Answer: version 1, tag 2, nonce, string key, string signature.
    let mut answer_head = vec![1, 2];
    answer_head.extend_from_slice(&RESPONDER_NONCE);
    answer_head.extend_from_slice(&(responder_key.len() as u32).to_be_bytes());
    answer_head.extend_from_slice(&responder_key);
    assert_eq!(messages[1][..answer_head.len()], answer_head);
    // An SSH signature blob: string "ssh-ed25519", string of 64 bytes.
    let signature = &messages[1][answer_head.len()..];
    assert_eq!(u32::from_be_bytes(signature[..4].try_into().unwrap()), 83);
    assert_eq!(signature.len(), 4 + 4 + 11 + 4 + 64);
    // Confirm: version 1, tag 3, string signature.
    assert_eq!(messages[2][..2], [1, 3]);
    assert_eq!(messages[2].len(), 2 + 4 + 83);
}

#[test]
fn a_responder_that_is_sent_the_recorded_messages_concludes_with_the_recorded_peer() {
    for (file, binding) in VARIANTS {
        a_responder_that_is_sent_the_recorded_messages_concludes_with_the_recorded_peer_in(
            file, binding,
        );
    }
}

fn a_responder_that_is_sent_the_recorded_messages_concludes_with_the_recorded_peer_in(
    file: &str,
    binding: Option<&[u8]>,
) {
    let (initiator, _, _, listening) = methods();
    let vectors = recorded(file);
    let messages: Vec<Vec<u8>> = vectors["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| unhex(message.as_str().unwrap()))
        .collect();
    let mut handshake = accept(&listening, binding);
    handshake.receive(&messages[0]).unwrap();
    assert_eq!(handshake.transmit().unwrap().unwrap(), messages[1]);
    assert!(handshake.transmit().unwrap().is_none());
    handshake.receive(&messages[2]).unwrap();
    let established = handshake.finish().unwrap();
    assert_eq!(established.peer, initiator.peer_id());
}

#[test]
fn an_initiator_that_is_sent_the_recorded_answer_sends_the_recorded_confirmation() {
    for (file, binding) in VARIANTS {
        an_initiator_that_is_sent_the_recorded_answer_sends_the_recorded_confirmation_in(
            file, binding,
        );
    }
}

fn an_initiator_that_is_sent_the_recorded_answer_sends_the_recorded_confirmation_in(
    file: &str,
    binding: Option<&[u8]>,
) {
    let (_, responder, dialing, _) = methods();
    let vectors = recorded(file);
    let messages: Vec<Vec<u8>> = vectors["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| unhex(message.as_str().unwrap()))
        .collect();
    let mut handshake = start(&dialing, binding);
    assert_eq!(handshake.transmit().unwrap().unwrap(), messages[0]);
    handshake.receive(&messages[1]).unwrap();
    assert_eq!(handshake.transmit().unwrap().unwrap(), messages[2]);
    assert_eq!(handshake.finish().unwrap().peer, responder.peer_id());
}

#[test]
fn a_recorded_message_with_a_nonce_of_another_run_does_not_verify() {
    for (file, binding) in VARIANTS {
        a_recorded_message_with_a_nonce_of_another_run_does_not_verify_in(file, binding);
    }
}

fn a_recorded_message_with_a_nonce_of_another_run_does_not_verify_in(
    file: &str,
    binding: Option<&[u8]>,
) {
    let (_, _, dialing, listening) = methods();
    let vectors = recorded(file);
    let confirm = unhex(vectors["messages"][2].as_str().unwrap());
    let offer = unhex(vectors["messages"][0].as_str().unwrap());
    // The same offer to a responder that draws another nonce: the recorded confirmation signs
    // the recorded responder nonce, so it does not verify.
    let other = Ssh::builder(Identity::generate_with(&fixed(RESPONDER_SEED)).unwrap())
        .initiators(Trust::pinned([dialing.identity().peer_id()]))
        .random(fixed([0xc3; 32]))
        .build();
    let mut handshake = accept(&other, binding);
    handshake.receive(&offer).unwrap();
    assert!(matches!(handshake.receive(&confirm), Err(Error::BadProof)));
    let _ = listening;
}

#[test]
fn the_bound_exchange_does_not_verify_without_its_binding() {
    let (_, _, unbound, _) = methods();
    let vectors = recorded("exchange_bound.json");
    let offer = unhex(vectors["messages"][0].as_str().unwrap());
    let answer = unhex(vectors["messages"][1].as_str().unwrap());
    let mut handshake = unbound.initiate().unwrap();
    assert_eq!(handshake.transmit().unwrap().unwrap(), offer);
    assert!(matches!(handshake.receive(&answer), Err(Error::BadProof)));
}
