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
