//! Keys: their text, generation, the signing callback and what an id is.

mod common;

use std::sync::{Arc, Mutex};

use coqui_peer::Random;
#[cfg(unix)]
use coqui_peer::storage::Folder;
use coqui_peer::storage::{Access, Memory, Storage as _};
use coqui_peer_ssh::ssh_key::private::KeypairData;
use coqui_peer_ssh::ssh_key::{HashAlg, LineEnding, PrivateKey, Signature};
use coqui_peer_ssh::{Algorithm, Error, Identity, MAX_KEY_FILE, Ssh, Trust};
use signature::Signer as _;

use common::{KINDS, Kind, identity, pinned_pair, private_key, run};

#[test]
fn an_openssh_key_is_read_back_as_the_same_identity() {
    let storage = Memory::default();
    for kind in KINDS {
        let key = private_key(kind);
        let name = format!("{kind:?}");
        let text = key.to_openssh(LineEnding::LF).unwrap();
        assert!(
            storage
                .create(&name, text.as_bytes(), Access::OwnerOnly)
                .unwrap()
        );
        let read = Identity::read(&storage, &name).unwrap().expect("a record");
        assert_eq!(
            read.peer_id(),
            Identity::from_private_key(key).unwrap().peer_id(),
            "{kind:?}"
        );
        assert!(read.holds_private_key());
    }
}

#[test]
fn what_is_not_a_private_key_is_refused() {
    assert!(matches!(Identity::from_openssh(""), Err(Error::Key)));
    // A public key line is not a private key.
    let public = private_key(Kind::Ed25519)
        .public_key()
        .to_openssh()
        .unwrap();
    assert!(matches!(Identity::from_openssh(&public), Err(Error::Key)));
}

#[test]
fn a_generated_key_is_ed25519_in_openssh_text() {
    let storage = Memory::default();
    let made = Identity::open_or_create(&storage, "id_ed25519").unwrap();
    assert_eq!(made.algorithm(), Algorithm::Ed25519);
    let record = storage.read("id_ed25519").unwrap().unwrap();
    assert_eq!(record[..], *made.to_openssh().unwrap().as_bytes());
    assert!(record.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----\n"));
    assert!(!record.contains(&b'\r'));
}

#[test]
fn generation_with_a_given_random_is_deterministic() {
    let fixed = || {
        Random::from_fn(|out| {
            out.fill(7);
            Ok(())
        })
    };
    let (first, second) = (
        Identity::generate_with(&fixed()).unwrap(),
        Identity::generate_with(&fixed()).unwrap(),
    );
    assert_eq!(first.peer_id(), second.peer_id());
    assert_ne!(first.peer_id(), Identity::generate().unwrap().peer_id());
    let failing = Random::from_fn(|_| Err(coqui_peer::Error::Random));
    assert!(matches!(
        Identity::generate_with(&failing),
        Err(Error::Random)
    ));
}

/// What an agent does: signs in the algorithm it is asked for.
fn sign_as_agent(
    key: &PrivateKey,
    message: &[u8],
    algorithm: Algorithm,
) -> Result<Signature, Error> {
    match (key.key_data(), algorithm) {
        (KeypairData::Rsa(pair), Algorithm::RsaSha256) => {
            (pair, Some(HashAlg::Sha256)).try_sign(message)
        }
        (KeypairData::Rsa(pair), Algorithm::RsaSha512) => {
            (pair, Some(HashAlg::Sha512)).try_sign(message)
        }
        _ => key.try_sign(message),
    }
    .map_err(|_| Error::Signer)
}

#[test]
fn a_signing_callback_stands_in_for_the_private_key() {
    for kind in KINDS {
        let key = private_key(kind);
        let held = Identity::from_private_key(key.clone()).unwrap();
        let requested = Arc::new(Mutex::new(Vec::new()));
        let seen = requested.clone();
        let agent = Identity::with_signer(key.public_key().clone(), move |message, algorithm| {
            seen.lock().unwrap().push(algorithm);
            sign_as_agent(&key, message, algorithm)
        })
        .unwrap();
        assert_eq!(agent.peer_id(), held.peer_id());
        assert!(!agent.holds_private_key());
        assert!(matches!(agent.to_openssh(), Err(Error::Key)));

        let server = identity(Kind::Ed25519);
        let (dialing, listening) = pinned_pair(&agent, &server);
        let outcome = run(&dialing, &listening);
        assert_eq!(outcome.dialer.unwrap().peer, server.peer_id(), "{kind:?}");
        assert_eq!(outcome.listener.unwrap().peer, agent.peer_id(), "{kind:?}");
        assert_eq!(*requested.lock().unwrap(), [held.algorithm()], "{kind:?}");
    }
}

/// An identity whose signer is wrong, answering a client that pins it: the failure is at the
/// responder's first message, where it must sign.
fn liar_fails(liar: Identity) {
    let client = identity(Kind::Ed25519);
    let server = Ssh::builder(liar.clone())
        .initiators(Trust::pinned([client.peer_id()]))
        .build();
    let dialing = Ssh::builder(client)
        .responders(Trust::pinned([liar.peer_id()]))
        .build();
    let outcome = run(&dialing, &server);
    assert!(
        matches!(outcome.listener, Err(Error::Signer)),
        "{outcome:?}"
    );
    assert!(outcome.dialer.is_err());
}

#[test]
fn a_signer_with_another_key_is_refused_before_anything_is_sent() {
    let (key, other) = (private_key(Kind::Ed25519), private_key(Kind::Ed25519));
    liar_fails(
        Identity::with_signer(key.public_key().clone(), move |message, algorithm| {
            sign_as_agent(&other, message, algorithm)
        })
        .unwrap(),
    );
}

#[test]
fn a_signer_in_another_algorithm_is_refused() {
    let (key, ecdsa) = (private_key(Kind::Ed25519), private_key(Kind::EcdsaNistP256));
    liar_fails(
        Identity::with_signer(key.public_key().clone(), move |message, _| {
            sign_as_agent(&ecdsa, message, Algorithm::EcdsaNistP256)
        })
        .unwrap(),
    );
}

#[test]
fn a_signer_that_fails_fails_the_handshake() {
    let key = private_key(Kind::Ed25519);
    liar_fails(Identity::with_signer(key.public_key().clone(), |_, _| Err(Error::Signer)).unwrap());
}

#[test]
fn identity_debug_shows_the_id_and_no_key() {
    let identity = identity(Kind::Ed25519);
    let shown = format!("{identity:?}");
    assert!(shown.contains(&identity.peer_id().to_string()));
    assert!(!shown.to_lowercase().contains("private"));
}

/// A user's key file, `Folder::of_file` then `owner_only`: refused where OpenSSH refuses it.
#[cfg(unix)]
#[test]
fn a_key_file_others_have_any_access_to_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let key = private_key(Kind::Ed25519);
    let path = dir.path().join("id");
    std::fs::write(&path, &*key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    let (folder, name) = Folder::of_file(&path).unwrap();
    let folder = folder.owner_only();
    for (mode, accepted) in [
        (0o600, true),
        (0o400, true),
        (0o640, false),
        (0o620, false),
        (0o604, false),
        (0o644, false),
    ] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        for result in [
            Identity::read(&folder, &name),
            Identity::open_or_create(&folder, &name).map(Some),
        ] {
            if accepted {
                assert!(result.unwrap().is_some(), "{mode:o}");
            } else {
                assert!(
                    matches!(&result, Err(Error::Io(io)) if io.kind() == std::io::ErrorKind::PermissionDenied),
                    "{mode:o}: {result:?}"
                );
            }
        }
    }
}

#[test]
fn a_record_larger_than_any_key_is_refused() {
    let storage = Memory::default();
    // A key followed by blank lines: a key at the limit, and too long one byte over it.
    let mut record = Identity::generate()
        .unwrap()
        .to_openssh()
        .unwrap()
        .as_bytes()
        .to_vec();
    record.resize(MAX_KEY_FILE, b'\n');
    storage.create("at", &record, Access::OwnerOnly).unwrap();
    record.push(b'\n');
    storage.create("over", &record, Access::OwnerOnly).unwrap();
    assert!(!matches!(
        Identity::read(&storage, "at"),
        Err(Error::TooLong)
    ));
    assert!(matches!(
        Identity::read(&storage, "over"),
        Err(Error::TooLong)
    ));
    assert!(matches!(
        Identity::open_or_create(&storage, "over"),
        Err(Error::TooLong)
    ));
}
