# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- **The SSH-key method of `coqui-peer`.** `Ssh` implements `coqui_peer::Method`: a three-message, message-framed
  handshake in which each side sends a nonce and its public key and signs `"coqui-peer-ssh v1"`, a role byte, both
  nonces and both public keys. `ssh-ed25519`, `ecdsa-sha2-nistp256` and `rsa-sha2-256` are accepted by the default
  `Profile`; a peer's id is `sha256:{hex}` of the public key's wire encoding, the bytes OpenSSH fingerprints. The output is
  `Plaintext`, which says that the method encrypts nothing, and `Established::key` is the peer's public key.
- **`Identity`** reads an unencrypted OpenSSH private key file (`read`, `from_openssh`), generates and writes an
  `ssh-ed25519` key (`generate`, `open_or_create`, `write_new`), or signs through a callback (`with_signer`), for an SSH agent.
- **Channel binding.** `SshHandshake::bind(bytes)` signs a value of the caller's transport (a TLS exporter value, Noise's handshake hash) into the transcript as a last length-prefixed `string`, empty for none. The binding belongs to one handshake and `Plaintext::bound` reports it. Two ends with different values, such as a relay between two channels, fail with `Error::BadProof`. The transcript always ends in that `string`, so the wire differs from a transcript without it.
- **Purpose label.** `SshBuilder::purpose(bytes)` signs an application label into the transcript, as a length-prefixed `string` before the binding, empty for none. Two ends with different labels fail with `Error::BadProof`.
- **`Trust`** admits a proven peer by pinned ids, by a `TrustStore` read at each handshake, or by the host's own decision.
- **`Profile`** names the signature algorithms and RSA key sizes a side accepts; `OnOutside` says whether a value outside it is
  refused (`Error::OutsideProfile`) or reported in `Plaintext::outside`.
