//! Pairing through coqui-peer's trust store, and the host deciding by itself.

mod common;

use std::sync::{Arc, Mutex};

use coqui_peer::{Method, TrustStore};
use coqui_peer_ssh::{Error, Identity, Ssh, Trust};

use common::{Kind, identity, run, run_handshakes};

fn dialing(client: &Identity, server: &Identity) -> Ssh {
    Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build()
}

#[test]
fn a_stranger_waits_until_an_operator_accepts_it() {
    let dir = tempfile::tempdir().unwrap();
    let store = TrustStore::open(dir.path()).unwrap();
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::EcdsaNistP256));
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::Store(store.clone()))
        .build();
    let dialing = dialing(&client, &server);

    // First contact: proven, not trusted, recorded as waiting under its method.
    let outcome = run(&dialing, &listening);
    assert!(
        matches!(outcome.listener, Err(Error::Untrusted)),
        "{outcome:?}"
    );
    let waiting = store.waiting().unwrap();
    assert_eq!(
        waiting.iter().map(|entry| entry.id).collect::<Vec<_>>(),
        [client.peer_id()]
    );
    assert_eq!(
        store.waiting_key(&client.peer_id()),
        Some(client.key_material())
    );
    assert!(!store.is_accepted(&client.peer_id()));

    // The operator accepts it by id; the next handshake finds it.
    store.accept(&client.peer_id()).unwrap();
    let outcome = run(&dialing, &listening);
    assert_eq!(outcome.listener.unwrap().peer, client.peer_id());
    assert_eq!(outcome.dialer.unwrap().peer, server.peer_id());
    assert_eq!(
        store.accepted_key(&client.peer_id()),
        Some(client.key_material())
    );
}

#[test]
fn a_removed_peer_is_refused_again() {
    let dir = tempfile::tempdir().unwrap();
    let store = TrustStore::open(dir.path()).unwrap();
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    store.accept_key(&client.key_material()).unwrap();
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::Store(store.clone()))
        .build();
    let dialing = dialing(&client, &server);
    assert!(run(&dialing, &listening).listener.is_ok());
    assert!(store.remove(&client.peer_id()).unwrap());
    assert!(matches!(
        run(&dialing, &listening).listener,
        Err(Error::Untrusted)
    ));
}

/// The key-proof contract: a presented key proves nothing, so one whose signature fails is never
/// recorded as waiting.
#[test]
fn a_key_that_fails_its_proof_is_not_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let store = TrustStore::open(dir.path()).unwrap();
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::Store(store.clone()))
        .build();
    let dialing = dialing(&client, &server);
    // The third message, the initiator's proof, has its last byte changed.
    let outcome = run_handshakes(
        dialing.initiate().unwrap(),
        listening.respond(None).unwrap(),
        |index, mut message| {
            if index == 2 {
                let last = message.len() - 1;
                message[last] ^= 0xff;
            }
            message
        },
    );
    assert!(
        matches!(outcome.listener, Err(Error::BadProof)),
        "{outcome:?}"
    );
    assert!(store.waiting().unwrap().is_empty());
}

#[test]
fn the_dialer_records_nobody_when_it_refuses_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let store = TrustStore::open(dir.path()).unwrap();
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::Store(store.clone()))
        .build();
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    assert!(matches!(
        run(&dialing, &listening).dialer,
        Err(Error::Untrusted)
    ));
    // An initiator queues nobody: waiting entries are for a side that accepts connections.
    assert!(store.waiting().unwrap().is_empty());
    store.accept_key(&server.key_material()).unwrap();
    assert!(run(&dialing, &listening).dialer.is_ok());
}

#[test]
fn the_host_decides_with_the_proven_key_and_the_source() {
    let (client, server) = (identity(Kind::Ed25519), identity(Kind::Ed25519));
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::asked(move |key, answering, source| {
            log.lock().unwrap().push((key.id(), answering, source));
            true
        }))
        .build();
    let dialing = dialing(&client, &server);
    let source = "192.0.2.7:4000".parse().unwrap();
    let outcome = run_handshakes(
        dialing.initiate().unwrap(),
        listening.respond(Some(source)).unwrap(),
        |_, message| message,
    );
    assert!(outcome.listener.is_ok());
    assert_eq!(
        *asked.lock().unwrap(),
        [(client.peer_id(), true, Some(source))]
    );
}

#[test]
fn a_proven_successor_of_an_accepted_key_is_promoted() {
    let dir = tempfile::tempdir().unwrap();
    let store = TrustStore::open(dir.path()).unwrap();
    let (old, new, server) = (
        identity(Kind::Ed25519),
        identity(Kind::EcdsaNistP256),
        identity(Kind::Ed25519),
    );
    store.accept_key(&old.key_material()).unwrap();
    store
        .announce_successor(&old.peer_id(), &new.key_material())
        .unwrap();
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::Store(store.clone()))
        .build();
    // The new key proves itself in a handshake, and the store promotes it.
    let outcome = run(&dialing(&new, &server), &listening);
    assert_eq!(outcome.listener.unwrap().peer, new.peer_id());
    assert!(store.is_accepted(&new.peer_id()));
    assert!(
        store
            .retiring()
            .unwrap()
            .iter()
            .any(|retiring| retiring.id == old.peer_id())
    );
}

#[test]
fn a_successor_that_needs_approval_is_proven_and_not_promoted() {
    use coqui_peer::RotationOptions;

    let dir = tempfile::tempdir().unwrap();
    let mut rotation = RotationOptions::default();
    rotation.require_approval = true;
    let store = TrustStore::builder()
        .state_dir(dir.path())
        .rotation(rotation)
        .build()
        .unwrap();
    let (old, new, server) = (
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
        identity(Kind::Ed25519),
    );
    store.accept_key(&old.key_material()).unwrap();
    store
        .announce_successor(&old.peer_id(), &new.key_material())
        .unwrap();
    let listening = Ssh::builder(server.clone())
        .initiators(Trust::Store(store.clone()))
        .build();
    let outcome = run(&dialing(&new, &server), &listening);
    assert!(
        matches!(outcome.listener, Err(Error::Untrusted)),
        "{outcome:?}"
    );
    assert!(!store.is_accepted(&new.peer_id()));
    let successors = store.successors().unwrap();
    assert!(successors[0].proven.is_some(), "the proof is recorded");
    // The operator approves.
    store.promote_successor(&new.peer_id()).unwrap();
    assert!(store.is_accepted(&new.peer_id()));
}
