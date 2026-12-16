# coqui-peer-ssh

Two peers prove the OpenSSH keys they already have to each other by signing a transcript of the run, with no new
identity and no encryption. This is a method of [coqui-peer](https://boriken-dev.github.io/coqui-peer/), which holds
the peer id, the trust store and the sans-IO handshake trait.

!!! warning "Unreleased"
    The wire and the API may change at any commit. There are no releases for now: depend on a git
    revision.

```bash
cargo add --git https://github.com/Boriken-Dev/coqui-peer-ssh --rev <commit> coqui-peer-ssh
```

## What it proves, and what it does not

Each side sends a nonce and its public key, and signs `"coqui-peer-ssh v1"`, both nonces and both public keys with its
private key. A signature made for one run verifies in no other, and a key that did not sign is never asked about.

!!! danger "Authenticates keys; does not protect the channel"
    The method adds no encryption and no session key. Without a channel binding, anything carrying the connection can
    forward the three messages between two honest peers and then own it. Give both ends a binding from their transport
    (`SshHandshake::bind`, such as a TLS exporter value) and a relay between two channels fails the proof, but nothing
    after the handshake is protected either way: use the method under an encrypted transport, bound to it. The output
    type, `Plaintext`, says so.

## What the wire shows

The three messages travel in the clear, so anyone who watches the connection learns both public keys, and the initiator
sends its key before it knows the responder: a stranger that answers learns who dialled. An initiator also finishes
before it knows its confirmation was accepted, so a responder that then refuses the initiator is seen as a closed connection.
Run the handshake under an encrypted transport if either matters.

## How a key becomes an id

The id is the SHA-256 of the public key's wire encoding, the bytes OpenSSH fingerprints:

```bash
ssh-keygen -lf id_ed25519.pub        # SHA256:<base64>
cut -d' ' -f2 id_ed25519.pub | base64 -d | sha256sum   # the same hash, as hex
```

## Profiles

Which signature algorithms and RSA sizes a side accepts is a named `Profile`, data a person edits. A value outside it
is refused, or reported in the output for the host to judge.

The API reference is under
[Rust API](https://boriken-dev.github.io/coqui-peer-ssh/rust/index.html) for `main`. The source, the
wire protocol (`PROTOCOL.md`), the API header (`AGENTS.md`) and the changelog are in the
[repository](https://github.com/Boriken-Dev/coqui-peer-ssh).
