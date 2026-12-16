//! Mutual authentication, each key type, the refusals, and what a handshake does with bad bytes.

mod common;

use std::thread;

use coqui_peer::{DriveError, Handshake, Method, PeerId, drive_messages};
use coqui_peer_ssh::{Error, Ssh, Trust};

use common::{KINDS, Kind, identity, pinned_pair, pipes, run, run_handshakes};

#[test]
fn mutual_authentication_over_an_in_memory_transport() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, listening) = pinned_pair(&client, &server);
    let (mut near_end, mut far_end) = pipes();
    let serving = thread::spawn(move || {
        drive_messages(listening.respond(None).unwrap(), &mut far_end).unwrap()
    });
    let near = drive_messages(dialing.initiate().unwrap(), &mut near_end).unwrap();
    let far = serving.join().unwrap();

    assert_eq!(near.peer, server.peer_id());
    assert_eq!(far.peer, client.peer_id());
    // `key` is the peer's public key for a trust store; the output type says nothing is encrypted.
    assert_eq!(near.key, Some(server.key_material()));
    assert_eq!(far.key, Some(client.key_material()));
    assert_eq!(near.key.as_ref().unwrap().method, "ssh");
    assert_eq!(near.key.unwrap().id(), near.peer);
    assert!(near.session.outside.is_empty() && far.session.outside.is_empty());
}

#[test]
fn every_key_type_authenticates_against_every_other() {
    for dialer in KINDS {
        for listener in KINDS {
            let (client, server) = (identity(dialer), identity(listener));
            let (dialing, listening) = pinned_pair(&client, &server);
            let outcome = run(&dialing, &listening);
            let (near, far) = (outcome.dialer.unwrap(), outcome.listener.unwrap());
            assert_eq!(
                near.peer,
                server.peer_id(),
                "{dialer:?} dialing {listener:?}"
            );
            assert_eq!(
                far.peer,
                client.peer_id(),
                "{dialer:?} dialing {listener:?}"
            );
        }
    }
}

#[test]
fn the_id_is_the_openssh_fingerprint() {
    use coqui_peer_ssh::ssh_key::HashAlg;
    for kind in KINDS {
        let identity = identity(kind);
        let fingerprint = identity.public_key().fingerprint(HashAlg::Sha256);
        assert_eq!(
            identity.peer_id(),
            PeerId::from_bytes(fingerprint.sha256().expect("a SHA-256 fingerprint")),
            "{kind:?}"
        );
        assert_eq!(identity.key_material().id(), identity.peer_id());
        assert_eq!(identity.key_material().bytes, identity.wire_key());
    }
}

#[test]
fn a_dialer_refuses_a_responder_it_does_not_pin() {
    let (client, server, other) = (
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
    );
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([other.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    let outcome = run(&dialing, &listening);
    assert!(
        matches!(outcome.dialer, Err(Error::Untrusted)),
        "{outcome:?}"
    );
    // The dialer sent nothing after refusing, so the listener never finished.
    assert!(outcome.listener.is_err());
}

#[test]
fn a_responder_refuses_an_initiator_it_does_not_pin() {
    let (client, server, other) = (
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
    );
    let dialing = Ssh::builder(client)
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([other.peer_id()]))
        .build();
    let outcome = run(&dialing, &listening);
    assert!(
        matches!(outcome.listener, Err(Error::Untrusted)),
        "{outcome:?}"
    );
}

#[test]
fn a_pin_of_no_ids_admits_nobody() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = Ssh::builder(client)
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server).initiators(Trust::pinned([])).build();
    assert!(matches!(
        run(&dialing, &listening).listener,
        Err(Error::Untrusted)
    ));
}

#[test]
fn a_role_without_trust_cannot_start() {
    let identity = identity(Kind::Ed25519);
    let method = Ssh::builder(identity).build();
    assert!(matches!(method.initiate(), Err(Error::Unsupported)));
    assert!(matches!(method.respond(None), Err(Error::Unsupported)));
}

#[test]
fn a_signature_by_another_key_is_a_bad_proof() {
    let (client, server, thief) = (
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
    );
    // The thief answers as the server (it knows the server's public key) but signs with its own
    // key, and sends its own signature under the server's key.
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let honest = Ssh::builder(server.clone())
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    let impostor = Ssh::builder(thief)
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    let (mut dialing, mut honest, mut impostor) = (
        dialing.initiate().unwrap(),
        honest.respond(None).unwrap(),
        impostor.respond(None).unwrap(),
    );
    let offer = dialing.transmit().unwrap().unwrap();
    honest.receive(&offer).unwrap();
    impostor.receive(&offer).unwrap();
    let honest_answer = honest.transmit().unwrap().unwrap();
    let impostor_answer = impostor.transmit().unwrap().unwrap();
    // Keep the impostor's nonce and signature, and the honest side's key: the layout is
    // version, tag, nonce (32), key string, signature string.
    let honest_key_end = 2 + 32 + 4 + key_len(&honest_answer);
    let mut forged = impostor_answer[..2 + 32].to_vec();
    forged.extend_from_slice(&honest_answer[2 + 32..honest_key_end]);
    let impostor_key_end = 2 + 32 + 4 + key_len(&impostor_answer);
    forged.extend_from_slice(&impostor_answer[impostor_key_end..]);
    assert!(matches!(dialing.receive(&forged), Err(Error::BadProof)));
    // The dialer sends nothing after a refusal.
    assert!(dialing.transmit().is_err());
}

fn key_len(answer: &[u8]) -> usize {
    u32::from_be_bytes(answer[2 + 32..2 + 32 + 4].try_into().unwrap()) as usize
}

#[test]
fn a_flipped_bit_anywhere_in_a_message_ends_the_run() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, listening) = pinned_pair(&client, &server);
    let sizes: Vec<usize> = {
        let mut sizes = Vec::new();
        let outcome = run_handshakes(
            dialing.initiate().unwrap(),
            listening.respond(None).unwrap(),
            |_, message| {
                sizes.push(message.len());
                message
            },
        );
        assert!(outcome.dialer.is_ok() && outcome.listener.is_ok());
        sizes
    };
    assert_eq!(sizes.len(), 3);
    for (index, size) in sizes.iter().enumerate() {
        for byte in 0..*size {
            let outcome = run_handshakes(
                dialing.initiate().unwrap(),
                listening.respond(None).unwrap(),
                |at, mut message| {
                    if at == index {
                        message[byte] ^= 0x01;
                    }
                    message
                },
            );
            // A run with a changed byte never ends with both sides satisfied. (A change in the
            // initiator's own key, its nonce or its signature is caught by a signature or a pin.)
            assert!(
                outcome.dialer.is_err() || outcome.listener.is_err(),
                "message {index}, byte {byte}"
            );
        }
    }
}

#[test]
fn a_third_message_of_another_run_is_not_replayable() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, listening) = pinned_pair(&client, &server);
    let mut recorded = Vec::new();
    let first = run_handshakes(
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
        |_, message| {
            recorded.push(message.clone());
            message
        },
    );
    assert!(first.listener.is_ok());
    // A new run: the attacker sends the recorded offer and confirmation to a fresh responder.
    let mut victim = listening.respond(None).unwrap();
    victim.receive(&recorded[0]).unwrap();
    assert!(matches!(victim.receive(&recorded[2]), Err(Error::BadProof)));
}

#[test]
fn a_reflected_offer_is_refused() {
    let identity = identity(Kind::Ed25519);
    let method = Ssh::builder(identity.clone())
        .responders(Trust::pinned([identity.peer_id()]))
        .initiators(Trust::pinned([identity.peer_id()]))
        .build();
    let (mut dialing, mut listening) = (method.initiate().unwrap(), method.respond(None).unwrap());
    let offer = dialing.transmit().unwrap().unwrap();
    assert!(matches!(listening.receive(&offer), Err(Error::Malformed)));
}

#[test]
fn messages_out_of_their_place_or_shape_are_malformed() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, listening) = pinned_pair(&client, &server);
    let mut offer = dialing.initiate().unwrap();
    let offer = offer.transmit().unwrap().unwrap();
    // The wrong tag, version, a truncation, and bytes after the end.
    let mut wrong_tag = offer.clone();
    wrong_tag[1] = 2;
    let mut wrong_version = offer.clone();
    wrong_version[0] = 2;
    let truncated = offer[..offer.len() - 1].to_vec();
    let mut extended = offer.clone();
    extended.push(0);
    for bad in [
        wrong_tag,
        wrong_version,
        truncated,
        extended,
        Vec::new(),
        vec![1],
    ] {
        let mut listening = listening.respond(None).unwrap();
        assert!(matches!(listening.receive(&bad), Err(Error::Malformed)));
    }
    // An answer where an offer is due, and an offer where an answer is due.
    let mut responder = listening.respond(None).unwrap();
    responder.receive(&offer).unwrap();
    let answer = responder.transmit().unwrap().unwrap();
    let mut other = listening.respond(None).unwrap();
    assert!(matches!(other.receive(&answer), Err(Error::Malformed)));
    let mut dialer = dialing.initiate().unwrap();
    let _ = dialer.transmit().unwrap();
    assert!(matches!(dialer.receive(&offer), Err(Error::Malformed)));
}

#[test]
fn a_handshake_is_over_after_an_error_and_before_its_end_it_does_not_finish() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, listening) = pinned_pair(&client, &server);
    let mut listening = listening.respond(None).unwrap();
    assert!(!listening.is_complete());
    assert!(matches!(listening.receive(&[0]), Err(Error::Malformed)));
    assert!(matches!(listening.transmit(), Err(Error::State)));
    assert!(matches!(listening.receive(&[1, 1]), Err(Error::State)));
    assert!(matches!(listening.finish(), Err(Error::State)));
    let dialing = dialing.initiate().unwrap();
    assert!(matches!(dialing.finish(), Err(Error::State)));
}

#[test]
fn the_handshake_is_message_framed_and_over_a_stream_it_is_length_prefixed() {
    use coqui_peer::{Framing, drive_stream};
    use std::net::{TcpListener, TcpStream};

    let (client, server) = (identity(Kind::Ed25519), identity(Kind::EcdsaNistP256));
    let (dialing, listening) = pinned_pair(&client, &server);
    assert_eq!(dialing.initiate().unwrap().framing(), Framing::Message);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let serving = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        drive_stream(listening.respond(None).unwrap(), &mut stream).unwrap()
    });
    let mut stream = TcpStream::connect(address).unwrap();
    let near = drive_stream(dialing.initiate().unwrap(), &mut stream).unwrap();
    let far = serving.join().unwrap();
    assert_eq!(near.peer, server.peer_id());
    assert_eq!(far.peer, client.peer_id());
}

#[test]
fn a_transport_that_ends_is_an_io_error_not_a_pass() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let (dialing, _) = pinned_pair(&client, &server);
    let (mut near_end, far_end) = pipes();
    drop(far_end);
    let result = drive_messages(dialing.initiate().unwrap(), &mut near_end);
    assert!(matches!(result, Err(DriveError::Io(_))));
}
