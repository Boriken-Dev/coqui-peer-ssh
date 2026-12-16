//! A channel binding ties a run to the channel it ran on, one handshake at a time.

mod common;

use coqui_peer::{Handshake, Method};
use coqui_peer_ssh::{Error, Ssh, SshHandshake, Trust};

use common::{Kind, identity, run_handshakes};

fn bound(mut handshake: SshHandshake, binding: Option<&[u8]>) -> SshHandshake {
    if let Some(binding) = binding {
        handshake = handshake.bind(binding).unwrap();
    }
    handshake
}

fn pair(client_binding: Option<&[u8]>, server_binding: Option<&[u8]>) -> common::Run {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    run_handshakes(
        bound(dialing.initiate().unwrap(), client_binding),
        bound(listening.respond(None).unwrap(), server_binding),
        |_, message| message,
    )
}

#[test]
fn matching_bindings_authenticate_and_the_output_says_so() {
    let outcome = pair(Some(b"exporter value"), Some(b"exporter value"));
    let (near, far) = (outcome.dialer.unwrap(), outcome.listener.unwrap());
    assert!(near.session.bound && far.session.bound);
    let unbound = pair(None, None);
    assert!(!unbound.dialer.unwrap().session.bound);
    // An empty binding is none.
    assert!(!pair(Some(b""), Some(b"")).dialer.unwrap().session.bound);
}

#[test]
fn different_bindings_are_refused_at_the_first_signature_checked() {
    let outcome = pair(Some(b"channel one"), Some(b"channel two"));
    // The responder signs under its binding and the dialer verifies under its own.
    assert!(
        matches!(outcome.dialer, Err(Error::BadProof)),
        "{outcome:?}"
    );
    assert!(outcome.listener.is_err());
}

#[test]
fn a_binding_on_one_side_only_is_refused_both_ways() {
    let dialer_only = pair(Some(b"channel"), None);
    assert!(
        matches!(dialer_only.dialer, Err(Error::BadProof)),
        "{dialer_only:?}"
    );
    let listener_only = pair(None, Some(b"channel"));
    assert!(
        matches!(listener_only.dialer, Err(Error::BadProof)),
        "{listener_only:?}"
    );
}

#[test]
fn an_empty_binding_is_none_and_never_a_present_one() {
    assert!(pair(Some(b""), None).dialer.is_ok());
    assert!(pair(None, Some(b"")).listener.is_ok());
    // A binding that spells the encoding of an empty one does not equal one.
    assert!(pair(Some(&[0, 0, 0, 0]), None).dialer.is_err());
}

/// A relay stands between two honest peers, each on its own channel with its own binding, and
/// passes the three messages along unchanged.
#[test]
fn a_relay_between_two_channels_is_refused() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    let mut client_side = dialing
        .initiate()
        .unwrap()
        .bind(b"channel client-relay")
        .unwrap();
    let mut server_side = listening
        .respond(None)
        .unwrap()
        .bind(b"channel relay-server")
        .unwrap();
    let offer = client_side.transmit().unwrap().unwrap();
    server_side.receive(&offer).unwrap();
    let answer = server_side.transmit().unwrap().unwrap();
    assert!(matches!(client_side.receive(&answer), Err(Error::BadProof)));
    assert!(client_side.transmit().is_err());
}

/// The binding belongs to the connection, not to the method that both connections share.
#[test]
fn one_method_serves_connections_with_their_own_bindings() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    for binding in [&b"first channel"[..], b"second channel"] {
        let outcome = run_handshakes(
            dialing.initiate().unwrap().bind(binding).unwrap(),
            listening.respond(None).unwrap().bind(binding).unwrap(),
            |_, message| message,
        );
        assert!(
            outcome.dialer.is_ok() && outcome.listener.is_ok(),
            "{outcome:?}"
        );
    }
    // A binding from one connection is not left behind for the next.
    let outcome = run_handshakes(
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
        |_, message| message,
    );
    assert!(!outcome.dialer.unwrap().session.bound);
}

#[test]
fn a_binding_is_refused_once_a_run_is_under_way() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    let mut initiator = dialing.initiate().unwrap();
    let mut responder = listening.respond(None).unwrap();
    let offer = initiator.transmit().unwrap().unwrap();
    responder.receive(&offer).unwrap();
    assert!(matches!(responder.bind(b"late"), Err(Error::State)));
    let mut responder = listening.respond(None).unwrap();
    responder.receive(&offer).unwrap();
    let answer = responder.transmit().unwrap().unwrap();
    initiator.receive(&answer).unwrap();
    assert!(matches!(initiator.bind(b"late"), Err(Error::State)));
}

#[test]
fn nothing_printed_shows_a_binding() {
    let client = identity(Kind::Ed25519);
    let other = identity(Kind::Ed25519);
    let builder = Ssh::builder(client.clone()).responders(Trust::pinned([other.peer_id()]));
    let method = Ssh::builder(client)
        .responders(Trust::pinned([other.peer_id()]))
        .build();
    let handshake = method
        .initiate()
        .unwrap()
        .bind(b"secret exporter value")
        .unwrap();
    for shown in [
        format!("{builder:?}"),
        format!("{method:?}"),
        format!("{handshake:?}"),
    ] {
        assert!(!shown.contains("secret"), "{shown}");
        assert!(!shown.contains("115, 101"), "{shown}");
    }
}
