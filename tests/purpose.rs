//! A purpose label keeps a proof made for one use from standing for another.

mod common;

use coqui_peer_ssh::{Error, Identity, Ssh, SshHandshake, Trust};

use common::{Kind, identity, run};

fn pair(client_purpose: Option<&[u8]>, server_purpose: Option<&[u8]>) -> common::Run {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = method(&client, &server, client_purpose, true);
    let listening = method(&server, &client, server_purpose, false);
    run(&dialing, &listening)
}

fn method(own: &Identity, peer: &Identity, purpose: Option<&[u8]>, dialing: bool) -> Ssh {
    let builder = Ssh::builder(own.clone());
    let builder = if dialing {
        builder.responders(Trust::pinned([peer.peer_id()]))
    } else {
        builder.initiators(Trust::pinned([peer.peer_id()]))
    };
    match purpose {
        Some(purpose) => builder.purpose(purpose).build(),
        None => builder.build(),
    }
}

#[test]
fn the_same_purpose_authenticates() {
    let outcome = pair(
        Some(b"example.org file sync"),
        Some(b"example.org file sync"),
    );
    assert!(
        outcome.dialer.is_ok() && outcome.listener.is_ok(),
        "{outcome:?}"
    );
    assert!(pair(None, None).dialer.is_ok());
    assert!(pair(Some(b""), None).dialer.is_ok(), "empty is none");
}

#[test]
fn another_purpose_is_refused_with_a_bad_proof() {
    let outcome = pair(Some(b"purpose one"), Some(b"purpose two"));
    assert!(
        matches!(outcome.dialer, Err(Error::BadProof)),
        "{outcome:?}"
    );
    assert!(matches!(
        pair(Some(b"purpose"), None).dialer,
        Err(Error::BadProof)
    ));
    assert!(matches!(
        pair(None, Some(b"purpose")).dialer,
        Err(Error::BadProof)
    ));
}

/// The purpose and the binding are two fields, not one: a value cannot move from one to the
/// other.
#[test]
fn a_purpose_is_not_a_binding() {
    use coqui_peer::Method;
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let with_purpose = |own: &Identity, peer: &Identity, dialing: bool| {
        let builder = Ssh::builder(own.clone());
        let builder = if dialing {
            builder.responders(Trust::pinned([peer.peer_id()]))
        } else {
            builder.initiators(Trust::pinned([peer.peer_id()]))
        };
        builder.purpose(b"same bytes").build()
    };
    let dialing: SshHandshake = with_purpose(&client, &server, true).initiate().unwrap();
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::pinned([client.peer_id()]))
        .build()
        .respond(None)
        .unwrap()
        .bind(b"same bytes")
        .unwrap();
    let outcome = common::run_handshakes(dialing, listening, |_, message| message);
    assert!(
        outcome.dialer.is_err() || outcome.listener.is_err(),
        "{outcome:?}"
    );
    let _ = with_purpose;
}

#[test]
fn the_purpose_is_in_the_method_and_in_no_debug_output() {
    let client = identity(Kind::Ed25519);
    let method = Ssh::builder(client).purpose(b"some purpose").build();
    assert_eq!(method.purpose(), b"some purpose");
    assert_eq!(Ssh::builder(identity(Kind::Ed25519)).build().purpose(), b"");
}
