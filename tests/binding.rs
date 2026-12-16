//! A channel binding ties a run to the channel it ran on.

mod common;

use coqui_peer::{Handshake, Method};
use coqui_peer_ssh::{Error, Identity, Ssh, Trust};

use common::{Kind, identity, run};

fn method(own: &Identity, peer: &Identity, binding: Option<&[u8]>, dialing: bool) -> Ssh {
    let builder = Ssh::builder(own.clone());
    let builder = if dialing {
        builder.responders(Trust::pinned([peer.peer_id()]))
    } else {
        builder.initiators(Trust::pinned([peer.peer_id()]))
    };
    match binding {
        Some(binding) => builder.channel_binding(binding).build(),
        None => builder.build(),
    }
}

fn pair(client_binding: Option<&[u8]>, server_binding: Option<&[u8]>) -> common::Run {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    run(
        &method(&client, &server, client_binding, true),
        &method(&server, &client, server_binding, false),
    )
}

#[test]
fn matching_bindings_authenticate() {
    let outcome = pair(Some(b"exporter value"), Some(b"exporter value"));
    assert!(
        outcome.dialer.is_ok() && outcome.listener.is_ok(),
        "{outcome:?}"
    );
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
    let dialing = method(&client, &server, Some(b"channel client-relay"), true);
    let listening = method(&server, &client, Some(b"channel relay-server"), false);
    let (mut client_side, mut server_side) = (
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
    );
    let offer = client_side.transmit().unwrap().unwrap();
    server_side.receive(&offer).unwrap();
    let answer = server_side.transmit().unwrap().unwrap();
    assert!(matches!(client_side.receive(&answer), Err(Error::BadProof)));
    // Even the confirmation the client never made cannot be supplied by the relay: the server
    // would also refuse a signature made under the other channel's binding.
    assert!(client_side.transmit().is_err());
}
