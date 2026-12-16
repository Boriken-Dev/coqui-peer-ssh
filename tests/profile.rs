//! A profile is data: what it accepts, and what a value outside it does.

mod common;

use coqui_peer_ssh::{Algorithm, Error, OnOutside, Profile, Ssh, Trust};

use common::{Kind, identity, run};

fn with_profile(client_kind: Kind, server_kind: Kind, server_profile: Profile) -> common::Run {
    let (client, server) = (identity(client_kind), identity(server_kind));
    let dialing = Ssh::builder(client.clone())
        .responders(Trust::pinned([server.peer_id()]))
        .build();
    let listening = Ssh::builder(server)
        .initiators(Trust::pinned([client.peer_id()]))
        .profile(server_profile)
        .build();
    run(&dialing, &listening)
}

#[test]
fn the_default_profile_accepts_the_three_algorithms() {
    let profile = Profile::default();
    assert_eq!(
        profile.algorithms,
        [
            Algorithm::Ed25519,
            Algorithm::EcdsaNistP256,
            Algorithm::RsaSha256
        ]
    );
    assert_eq!((profile.min_rsa_bits, profile.max_rsa_bits), (2048, 8192));
    assert_eq!(profile.on_outside, OnOutside::Refuse);
    assert_eq!(profile.name, "default");
}

#[test]
fn an_algorithm_outside_the_profile_is_refused_with_the_report_as_data() {
    let mut profile = Profile::named("ed25519-only");
    profile.algorithms = vec![Algorithm::Ed25519];
    let outcome = with_profile(Kind::EcdsaNistP256, Kind::Ed25519, profile);
    let Err(Error::OutsideProfile(outside)) = outcome.listener else {
        panic!("{outcome:?}");
    };
    assert_eq!(outside.profile, "ed25519-only");
    assert_eq!(outside.setting, "algorithms");
    assert_eq!(outside.value, "ecdsa-sha2-nistp256");
    assert_eq!(outside.accepts, "ssh-ed25519");
    assert_eq!(
        outside.to_string(),
        "outside profile ed25519-only: algorithms is ecdsa-sha2-nistp256; ed25519-only accepts ssh-ed25519"
    );
}

#[test]
fn a_reporting_profile_lets_the_run_finish_and_lists_what_was_outside() {
    let mut profile = Profile::named("ed25519-only");
    profile.algorithms = vec![Algorithm::Ed25519];
    profile.on_outside = OnOutside::Report;
    let outcome = with_profile(Kind::EcdsaNistP256, Kind::Ed25519, profile);
    let far = outcome.listener.unwrap();
    // The key is ECDSA and so is its signature: the signature algorithm is what the profile names.
    let [outside] = far.session.outside.as_slice() else {
        panic!("{:?}", far.session.outside);
    };
    assert_eq!(outside.value, "ecdsa-sha2-nistp256");
    assert!(outcome.dialer.unwrap().session.outside.is_empty());
}

#[test]
fn an_rsa_key_outside_the_size_range_is_refused() {
    let mut profile = Profile::named("big-rsa");
    profile.min_rsa_bits = 3072;
    let outcome = with_profile(Kind::Rsa2048, Kind::Ed25519, profile);
    let Err(Error::OutsideProfile(outside)) = outcome.listener else {
        panic!("{outcome:?}");
    };
    assert_eq!(outside.setting, "rsa_bits");
    assert_eq!(outside.value, "2048");
    assert_eq!(outside.accepts, "3072..=8192");

    let mut small = Profile::named("small-rsa");
    small.max_rsa_bits = 1024;
    assert!(matches!(
        with_profile(Kind::Rsa2048, Kind::Ed25519, small).listener,
        Err(Error::OutsideProfile(_))
    ));
}

#[test]
fn a_profile_that_names_an_algorithm_accepts_it() {
    let mut profile = Profile::named("no-ed25519");
    profile.algorithms = vec![Algorithm::RsaSha256, Algorithm::EcdsaNistP256];
    assert!(
        with_profile(Kind::Rsa2048, Kind::Ed25519, profile.clone())
            .listener
            .is_ok()
    );
    assert!(matches!(
        with_profile(Kind::Ed25519, Kind::Ed25519, profile).listener,
        Err(Error::OutsideProfile(_))
    ));
}

#[test]
fn algorithms_have_their_ssh_names_and_parse_back() {
    for algorithm in [
        Algorithm::Ed25519,
        Algorithm::EcdsaNistP256,
        Algorithm::RsaSha256,
        Algorithm::RsaSha512,
    ] {
        assert_eq!(algorithm.name().parse::<Algorithm>().unwrap(), algorithm);
        assert_eq!(algorithm.to_string(), algorithm.name());
    }
    assert!("ssh-rsa".parse::<Algorithm>().is_err());
}

fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn ed25519_only() -> Profile {
    let mut profile = Profile::named("ed25519-only");
    profile.algorithms = vec![Algorithm::Ed25519];
    profile
}

/// A responder whose profile does not take the offered key's type refuses it before it spends
/// a signature on it.
#[test]
fn the_responder_checks_the_key_type_before_it_signs() {
    use coqui_peer::{Handshake, Method};

    let (client, server) = (identity(Kind::EcdsaNistP256), identity(Kind::Ed25519));
    let listening = Ssh::builder(server)
        .initiators(Trust::asked(|_, _, _| true))
        .profile(ed25519_only())
        .build();
    let dialing = Ssh::builder(client)
        .responders(Trust::asked(|_, _, _| true))
        .build();
    let offer = dialing.initiate().unwrap().transmit().unwrap().unwrap();
    let mut handshake = listening.respond(None).unwrap();
    let Err(Error::OutsideProfile(outside)) = handshake.receive(&offer) else {
        panic!("the offer was taken");
    };
    assert_eq!(
        (outside.setting, outside.value.as_str()),
        ("algorithms", "ecdsa-sha2-nistp256")
    );
    assert!(handshake.transmit().is_err(), "nothing was signed for it");
}

/// An initiator refuses an answer by a key outside its profile on the key alone, before it looks
/// at the signature: this one is not a signature at all.
#[test]
fn the_initiator_checks_the_key_type_before_it_verifies() {
    use coqui_peer::{Handshake, Method};

    let (client, server) = (identity(Kind::Ed25519), identity(Kind::EcdsaNistP256));
    let dialing = Ssh::builder(client)
        .responders(Trust::asked(|_, _, _| true))
        .profile(ed25519_only())
        .build();
    let mut handshake = dialing.initiate().unwrap();
    let _ = handshake.transmit().unwrap();
    let mut answer = vec![1, 2];
    answer.extend_from_slice(&[5; 32]);
    string(&mut answer, server.wire_key());
    string(&mut answer, b"not a signature");
    assert!(matches!(
        handshake.receive(&answer),
        Err(Error::OutsideProfile(_))
    ));
}

#[test]
fn a_key_type_the_crate_does_not_verify_is_not_an_algorithm_outside_a_profile() {
    use coqui_peer::{Handshake, Method};

    let listening = Ssh::builder(identity(Kind::Ed25519))
        .initiators(Trust::asked(|_, _, _| true))
        .build();
    let mut key = Vec::new();
    string(&mut key, b"ssh-dss");
    for _ in 0..4 {
        string(&mut key, &[1]);
    }
    let mut offer = vec![1, 1];
    offer.extend_from_slice(&[5; 32]);
    string(&mut offer, &key);
    let mut handshake = listening.respond(None).unwrap();
    assert!(matches!(
        handshake.receive(&offer),
        Err(Error::UnknownAlgorithm)
    ));
}
