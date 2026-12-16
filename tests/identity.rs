//! Keys: files, generation, the signing callback and what an id is.

mod common;

use std::sync::{Arc, Mutex};

use coqui_peer::Random;
use coqui_peer_ssh::ssh_key::private::KeypairData;
use coqui_peer_ssh::ssh_key::{HashAlg, LineEnding, PrivateKey, Signature};
use coqui_peer_ssh::{Algorithm, Error, Identity, Ssh, Trust};
use signature::Signer as _;

use common::{KINDS, Kind, identity, pinned_pair, private_key, run};

/// Writes a key file the way `ssh-keygen` does: for its owner alone.
fn write_private(path: &std::path::Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn an_openssh_key_file_is_read_back_as_the_same_identity() {
    let dir = tempfile::tempdir().unwrap();
    for kind in KINDS {
        let key = private_key(kind);
        let path = dir.path().join(format!("{kind:?}"));
        write_private(&path, key.to_openssh(LineEnding::LF).unwrap().as_bytes());
        let read = Identity::read(&path).unwrap().expect("the file exists");
        assert_eq!(
            read.peer_id(),
            Identity::from_private_key(key).unwrap().peer_id(),
            "{kind:?}"
        );
        assert!(read.holds_private_key());
    }
}

#[test]
fn a_missing_file_is_none_and_not_a_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Identity::read(&dir.path().join("none")).unwrap().is_none());
    let garbage = dir.path().join("garbage");
    write_private(&garbage, b"not a key");
    assert!(matches!(Identity::read(&garbage), Err(Error::Key)));
    assert!(matches!(Identity::from_openssh(""), Err(Error::Key)));
    // A public key line is not a private key.
    let public = private_key(Kind::Ed25519)
        .public_key()
        .to_openssh()
        .unwrap();
    assert!(matches!(Identity::from_openssh(&public), Err(Error::Key)));
}

#[test]
fn open_or_create_keeps_one_id_across_restarts_and_never_replaces_a_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys").join("id_ed25519");
    let first = Identity::open_or_create(&path).unwrap();
    let second = Identity::open_or_create(&path).unwrap();
    assert_eq!(first.peer_id(), second.peer_id());
    assert_eq!(first.algorithm(), Algorithm::Ed25519);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
        "{text:.40}"
    );
    assert!(!text.contains('\r'));
    let error = first.write_new(&path).unwrap_err();
    assert!(
        matches!(&error, Error::Io(io) if io.kind() == std::io::ErrorKind::AlreadyExists),
        "{error}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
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

#[cfg(unix)]
#[test]
fn a_key_file_others_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = tempfile::tempdir().unwrap();
    let key = private_key(Kind::Ed25519);
    let path = dir.path().join("id");
    std::fs::write(&path, &*key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    for (mode, readable) in [
        (0o600, true),
        (0o400, true),
        (0o640, false),
        (0o604, false),
        (0o644, false),
    ] {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let result = Identity::read(&path);
        if readable {
            assert!(result.unwrap().is_some(), "{mode:o}");
        } else {
            assert!(
                matches!(&result, Err(Error::Io(io)) if io.kind() == std::io::ErrorKind::PermissionDenied),
                "{mode:o}: {result:?}"
            );
        }
    }
}

#[test]
fn a_key_file_larger_than_any_key_is_refused_unread() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big");
    std::fs::write(&path, vec![b'a'; 1 << 20]).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(Identity::read(&path), Err(Error::TooLong)));
}
