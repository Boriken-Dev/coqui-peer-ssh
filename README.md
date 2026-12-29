# coqui-peer-ssh

[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](https://github.com/Boriken-Dev/coqui-peer-ssh/blob/main/LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/Boriken-Dev/coqui-peer-ssh/test.yml)](https://github.com/Boriken-Dev/coqui-peer-ssh/actions/workflows/test.yml)

**Two peers prove the OpenSSH keys they already have to each other by signing a transcript of the run, with no new
identity and no encryption.** This is a method of [`coqui-peer`](https://github.com/Boriken-Dev/coqui-peer), which holds the peer
id, the trust store and the sans-IO handshake trait. A host that has an SSH key (a server, a build host, a developer's
machine) pairs and is trusted by the id `ssh-keygen -lf` already prints. See the
[documentation](https://boriken-dev.github.io/coqui-peer-ssh/) and the
[wire protocol](https://github.com/Boriken-Dev/coqui-peer-ssh/blob/main/PROTOCOL.md).

> **Status: unreleased.** The wire and the API may change at any commit. **This method authenticates keys and does not
> protect the channel.** It encrypts nothing: its output is [`Plaintext`], and what follows the handshake travels as the
> caller sends it. Without a channel binding a relay can pass the three messages between two honest peers and own the
> connection, so use it under an encrypted transport, bound to it with `SshHandshake::bind`.

## Features

- **Three messages, message-framed**: each side sends a nonce, and each signs `"coqui-peer-ssh v1"`, both nonces and both public keys.
- **Your OpenSSH keys**: `ssh-ed25519` (the default), `ecdsa-sha2-nistp256` and RSA with `rsa-sha2-256`, read from an unencrypted OpenSSH private key in the application's storage, or held elsewhere behind a signing callback (an SSH agent). Nothing reads the environment.
- **The fingerprint is the id**: the SHA-256 of the public key's wire encoding, the bytes OpenSSH fingerprints, as `sha256:{hex}`.
- **Channel binding**: an optional value from the caller's transport (a TLS exporter, Noise's handshake hash) goes into the signed transcript, so a relay between two channels fails the proof.
- **A profile, not a hard-coded list**: which algorithms and RSA sizes a side accepts is a named, editable [`Profile`], and a value outside it is refused or reported as data.
- **Trust from `coqui-peer`**: fixed pins, a live `TrustStore` read at each handshake (with waiting entries for proved strangers), or a host's own decision.
- **Sans-IO**: the caller owns the transport, over a stream or messages.

## Installation

```bash
cargo add --git https://github.com/Boriken-Dev/coqui-peer-ssh --rev <commit> coqui-peer-ssh
```

This crate names `coqui-peer` by git revision. A consumer that uses `coqui-peer` directly names the same revision, as
`Cargo.toml` here does, so both see one `PeerId` type.

There are no Cargo features. Rust 1.89 or later. A build depends on `coqui-peer`, `ssh-key`, `ed25519-dalek`, `signature`, `getrandom` and `zeroize`.

## Quick start

Prove both keys over any message transport:

```rust
use std::sync::mpsc::{Receiver, Sender, channel};
use std::{io, thread};

use coqui_peer::{MessageTransport, Method, drive_messages};
use coqui_peer_ssh::{Identity, Ssh, Trust};

struct Pipe(Sender<Vec<u8>>, Receiver<Vec<u8>>);

impl MessageTransport for Pipe {
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.0.send(message.to_vec()).map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.1.recv().map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// A key an SSH client already has is read with `Identity::read`, below.
let (client, server) = (Identity::generate()?, Identity::generate()?);
let dialing = Ssh::builder(client.clone()).responders(Trust::pinned([server.peer_id()])).build();
let listening = Ssh::builder(server.clone()).initiators(Trust::pinned([client.peer_id()])).build();

let ((to_server, at_server), (to_client, at_client)) = (channel(), channel());
let serving = thread::spawn(move || {
    drive_messages(listening.respond(None).unwrap(), &mut Pipe(to_client, at_server)).unwrap()
});
let near = drive_messages(dialing.initiate()?, &mut Pipe(to_server, at_client))?;
let far = serving.join().unwrap();
assert_eq!(near.peer, server.peer_id());
assert_eq!(far.peer, client.peer_id());
# Ok(())
# }
```

The application says where a key is kept, by giving a `coqui_peer::storage::Storage`: its own database or key store, memory,
or files with `Folder` (coqui-peer's feature `folder`, which this crate leaves off):

```rust
use coqui_peer::storage::Memory;
use coqui_peer_ssh::Identity;

# fn main() -> Result<(), coqui_peer_ssh::Error> {
let storage = Memory::default(); // or `Folder::at(state_directory)`, or your own
let identity = Identity::open_or_create(&storage, "id_ed25519")?; // made the first time
assert!(!Identity::generate()?.create(&storage, "id_ed25519")?); // a record is never replaced
assert_eq!(Identity::read(&storage, "id_ed25519")?.unwrap().peer_id(), identity.peer_id());
# Ok(())
# }
```

A key file its user names is a folder and a name. `owner_only()` refuses, on Unix, a file that group or others have any access to, as
OpenSSH does; without it the file is read whoever else can:

```rust,no_run
use coqui_peer::storage::Folder;
use coqui_peer_ssh::Identity;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let (folder, name) = Folder::of_file("/home/ana/.ssh/id_ed25519")?;
let identity = Identity::read(&folder.owner_only(), &name)?.ok_or("no such key file")?;
# Ok(())
# }
```

## API overview

Everything is at the crate root.

| Item | Purpose |
| --- | --- |
| `Identity` | an OpenSSH key: kept in the application's storage, generated, or behind a signing callback |
| `Ssh`, `SshBuilder`, `SshHandshake` | the `coqui_peer::Method`, in both roles |
| `Plaintext` | what a run yields: what was outside the profile; its type says nothing is encrypted |
| `Trust`, `Admit` | whom a role admits: fixed pins, a `TrustStore`, or the host's decision |
| `Profile`, `Algorithm`, `OnOutside`, `Outside` | which algorithms and RSA sizes are accepted, and the report of a value outside |
| `pair` | `coqui_peer::pair`, for pairing over any channel |

## Development

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

### Releasing

There are no releases for now. Every `v*` tag needs the maintainer's explicit go-ahead.

## License

Mozilla Public License 2.0: [LICENSE](https://github.com/Boriken-Dev/coqui-peer-ssh/blob/main/LICENSE).
