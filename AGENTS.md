# `coqui-peer-ssh` — API header

Header-file-style reference for the `coqui-peer-ssh` crate: every public item with its signature, contract and
gotchas, so the crate can be used without reading its source. It ships inside the package and is self-contained.
Development documentation lives with the source at <https://github.com/Boriken-Dev/coqui-peer-ssh>.

No Cargo features. MSRV Rust 1.89. A build depends on `coqui-peer` (by git revision, `02f191f`), `ssh-key` (pinned to 0.7.0, with `alloc`, `ed25519`, `p256`, `rsa`), `ed25519-dalek` (strict verification), `signature`, `getrandom` and `zeroize`. This crate is unreleased and has had no
outside review: depend on a git revision, name the same `coqui-peer` revision if you use it directly, and expect the wire
and API to change at any commit. This is the method named `ssh` of `coqui-peer` (`PeerId`, `TrustStore`, the sans-IO
`Handshake`); its API header ships in that crate. `PROTOCOL.md` ships here and is the wire.

Imports: everything is at the crate root, including re-exports of `coqui-peer`'s `Established`, `KeyMaterial`,
`MessageTransport`, `Method`, `PeerId`, `Random`, `TrustStore` and `pair`, and of the `ssh_key` crate (so `PrivateKey`,
`PublicKey` and `Signature` need no second dependency). No `unsafe` code (`#![forbid(unsafe_code)]`). No process-wide
state. Nothing reads a file or an environment variable: an identity is a record of the storage the caller gives.

## The method (`coqui_peer_ssh::{Ssh, SshBuilder, SshHandshake, Plaintext}`)

```rust
pub const METHOD: &str = "ssh";
pub struct Ssh;                                  // Clone (shares one configuration), Debug
impl Ssh {
    pub fn builder(identity: Identity) -> SshBuilder;
    pub fn identity(&self) -> &Identity;  pub fn profile(&self) -> &Profile;
    pub fn purpose(&self) -> &[u8];
}
pub struct SshBuilder;                           // #[must_use], Debug
impl SshBuilder {
    pub fn responders(self, Trust) -> Self;      // whom initiate() admits as the responder
    pub fn initiators(self, Trust) -> Self;      // whom respond() admits as the initiator
    pub fn profile(self, Profile) -> Self;       // default: Profile::default()
    pub fn random(self, Random) -> Self;         // default: random(), the operating system's
    pub fn purpose(self, impl Into<Vec<u8>>) -> Self;     // default: none (empty); an application label signed into the transcript
    pub fn build(self) -> Ssh;
}
impl Method for Ssh {                            // name() == "ssh"
    type Handshake = SshHandshake;
    fn initiate(&self) -> Result<SshHandshake, Error>;                 // Unsupported without responders; Random
    fn respond(&self, source: Option<SocketAddr>) -> Result<SshHandshake, Error>;   // Unsupported without initiators
}
impl SshHandshake { pub fn bind(self, binding: &[u8]) -> Result<SshHandshake, Error>; }
impl Handshake for SshHandshake {                // Framing::Message; Output = Plaintext; Error = Error
    // transmit gives messages 1 (initiator, ready at once), 2, 3; receive takes exactly one message.
}
pub fn random() -> Random;                       // the operating system's generator
pub const MAX_HANDSHAKE_MESSAGE: usize = 16 * 1024;
pub const NONCE_LEN: usize = 32;
pub const TRANSCRIPT_LABEL: &[u8] = b"coqui-peer-ssh v1";
```

`finish` gives `Established { peer, key: Some(peer key), session: Plaintext }`. `peer` is the id of the peer's key, and `key`
is its material for a `TrustStore`, as in the other methods; the method has no session key, and `Plaintext` is what says so.

```rust
#[non_exhaustive] pub struct Plaintext { pub outside: Vec<Outside>, pub bound: bool }   // Debug, Clone, Eq
```

`Plaintext` is the output type and says that nothing here is encrypted or bound to the connection: what follows the
handshake travels as the caller sends it. `outside` is empty unless the profile reports (`OnOutside::Report`).

## Identity (`coqui_peer_ssh::Identity`)

```rust
pub struct Identity;                             // Clone (shares the key), Debug shows the id only
impl Identity {
    pub fn from_private_key(ssh_key::PrivateKey) -> Result<Identity, Error>;   // Key: encrypted, or not ed25519 / ecdsa P-256 / rsa
    pub fn from_openssh(text: &str) -> Result<Identity, Error>;                // unencrypted OpenSSH private key text
    pub fn with_signer(public: PublicKey,
        sign: impl Fn(&[u8], Algorithm) -> Result<Signature, Error> + Send + Sync + 'static) -> Result<Identity, Error>;
    pub fn generate() -> Result<Identity, Error>;                       // ssh-ed25519, operating system's generator
    pub fn generate_with(&Random) -> Result<Identity, Error>;           // the seed is 32 bytes from `random`
    // S: Storage + ?Sized (coqui_peer::storage)
    pub fn read(storage: &S, name: &str) -> Result<Option<Identity>, Error>;   // None: no record; never makes one; TooLong over MAX_KEY_FILE
    pub fn create(&self, storage: &S, name: &str) -> Result<bool, Error>;      // Access::OwnerOnly; false, changing nothing, when a record is there
    pub fn open_or_create(storage: &S, name: &str) -> Result<Identity, Error>; // of concurrent callers one creates it, all get it
    pub fn to_openssh(&self) -> Result<Zeroizing<String>, Error>;       // Key without a private key
    pub fn peer_id(&self) -> PeerId;  pub fn key_material(&self) -> KeyMaterial;
    pub fn public_key(&self) -> &PublicKey;  pub fn wire_key(&self) -> &[u8];
    pub fn algorithm(&self) -> Algorithm;  pub fn holds_private_key(&self) -> bool;
}
pub const MAX_KEY_FILE: usize = 64 * 1024;
```

**Where it is kept is the application's choice**: a record of its `coqui_peer::storage::Storage` (a table, a key store),
of `Memory`, or a file with `Folder`, from coqui-peer's feature `folder`, which this crate does not turn on. The record is
the OpenSSH text, byte for byte. A storage's own error arrives unchanged, kind and text, in `Error::Io`.

```rust
let identity = Identity::open_or_create(&storage, "id_ed25519")?;        // the application's Storage
let identity = Identity::open_or_create(&Folder::at(state_dir), "id_ed25519")?;
let (folder, name) = Folder::of_file(path)?;                             // a key file a user names
let identity = Identity::read(&folder.owner_only(), &name)?;
```

**Give a user's key file through `owner_only()`**: on Unix it refuses a file that group or others have any access to
(`Error::Io`, of kind `PermissionDenied`), as OpenSSH does. This crate makes no such check itself.

`peer_id` is the SHA-256 of `wire_key`, the bytes OpenSSH fingerprints. `key_material` is method `ssh`, label
`SSH PUBLIC KEY`, bytes `wire_key`. A key of the wrong type, or encrypted, is `Error::Key`; give an encrypted key's
public key to `with_signer` and sign through an SSH agent. The signer is called once per handshake, on the thread that
drives it, with the transcript and the algorithm to sign in (`rsa-sha2-256` for an RSA key); the handshake refuses a
signature of another algorithm or that does not verify under `public` (`Error::Signer`), so a callback that signs
with the wrong key never sends anything. A private key is never read from the environment.

## Purpose

`SshBuilder::purpose(bytes)` gives the method an application label (`"example.org file sync"`) that is signed into every
transcript, as a length-prefixed `string` before the binding, and never sent. Both ends must give the same bytes or the run
fails with `Error::BadProof`; empty is none. It keeps a proof made for one use from standing for another.

## Channel binding

`SshHandshake::bind(self, &[u8]) -> Result<SshHandshake, Error>` takes a value both ends read from the transport they run on (a TLS exporter value,
Noise's handshake hash). It is signed in the transcript, as a last length-prefixed `string`, and never sent: both ends
must give the same bytes, and two ends on different channels (a relay between them) fail with `Error::BadProof`. An empty
value is the same as none, and a present value is never confused with none. The binding belongs to one handshake, so one `Ssh` serves many channels;
`bind` is refused (`Error::State`) once this side has received its first message (the answer, for an initiator), and a value of
4 GiB or more is `Error::TooLong`. `Plaintext::bound` says whether a run was bound, for a caller that requires it. **Without a binding the method authenticates keys and does not protect the channel**: a relay
can pass the three messages between two honest peers and then own the connection. With one, the relay is refused, but
nothing after the handshake is encrypted or authenticated, so use the method under an encrypted transport and bound to it.

## Trust (`coqui_peer_ssh::{Trust, Admit}`)

```rust
#[non_exhaustive] pub enum Trust { Pinned(BTreeSet<PeerId>), Store(TrustStore), Asked(Arc<dyn Admit>) }
impl Trust { pub fn pinned(impl IntoIterator<Item = PeerId>) -> Trust;
             pub fn asked(impl Fn(&KeyMaterial, answering: bool, Option<SocketAddr>) -> bool + Send + Sync + 'static) -> Trust; }
pub trait Admit: Send + Sync { fn admit(&self, key: &KeyMaterial, answering: bool, source: Option<SocketAddr>) -> bool; }
```

Trust is asked after the peer's signature verified, at most once per handshake. `Pinned` admits the listed ids (an empty
set admits nobody). `Store` reads the store at each handshake: an accepted key is admitted, the proven successor of an
accepted key is promoted as the store's rotation options say, and a responder records a proven stranger as waiting
(bounded by the store) and refuses it until an operator calls `TrustStore::accept`. An initiator records nobody. `Asked`
is the host's own decision and records nothing. There is no variant that admits any proven key.

## Profiles (`coqui_peer_ssh::{Profile, Algorithm, OnOutside, Outside}`)

```rust
#[non_exhaustive] pub enum Algorithm { Ed25519, EcdsaNistP256, RsaSha256, RsaSha512 }   // Copy, Ord, Display, FromStr (Err = Error)
impl Algorithm { pub const fn name(self) -> &'static str; }   // "ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512"
#[non_exhaustive] pub struct Profile { pub name: String, pub algorithms: Vec<Algorithm>, pub min_rsa_bits: u32,
                                       pub max_rsa_bits: u32, pub on_outside: OnOutside }   // Clone, Debug, Eq
impl Default for Profile { /* "default": Ed25519, EcdsaNistP256, RsaSha256; 2048..=8192; Refuse */ }
impl Profile { pub fn named(impl Into<String>) -> Profile; }      // the default under another name
#[non_exhaustive] pub enum OnOutside { Refuse /* default */, Report }
#[non_exhaustive] pub struct Outside { pub profile: String, pub setting: &'static str, pub value: String, pub accepts: String }
```

A profile is compared with the peer's signature algorithm and, for an RSA key, its size. The size is the true bit length of the
modulus, and the `rsa` crate refuses keys over 8192 bits whatever `max_rsa_bits` says. A value outside it is
`Error::OutsideProfile(Outside)` under `Refuse`, or listed in `Plaintext::outside` under `Report`. `setting` is
`algorithms` or `rsa_bits`; `Outside`'s `Display` reads `outside profile P: S is V; P accepts R`. Change a profile by
mutating the value (`profile.algorithms.push(Algorithm::RsaSha512)`). A profile applies to what this side verifies; it does
not limit what this side's own key signs with.

## Errors (`coqui_peer_ssh::Error`)

`Error` (non-exhaustive): `Malformed` (length, version, tag, a key not in its canonical encoding, the peer presenting this
side's own key, or place in the exchange), `BadProof` (the peer's signature does not verify), `Untrusted` (proved, and
`Trust` does not admit it), `Unsupported` (no trust for that role), `State` (the handshake is over, or `finish` too
early), `Random`, `TooLong` (a binding of 4 GiB or more), `Key`, `Signer`, `UnknownAlgorithm` (a key or signature this crate cannot verify), `OutsideProfile(Outside)`,
`Io(io::Error)`. `Display` is one lowercase clause and never quotes a key, a signature or a path. A handshake is over
after an error: nothing queued leaves, and `transmit` is `State`.

## Gotchas

- The handshake authenticates keys and does not protect the channel: no encryption, no session key. Without a channel
  binding a relay can forward it between two honest peers and own the connection; with one it is refused, but later
  messages are still plaintext. Run it under an encrypted transport, bound to it.
- A responder signs for any key that sends it message 1; an RSA responder pays a private-key operation for each. Bound
  connections and time in the host.
- Key types: `ssh-ed25519`, `ecdsa-sha2-nistp256` and RSA only; others (P-384, P-521, DSA, FIDO, certificates) are
  `Error::Key` as identities and `UnknownAlgorithm` or `Malformed` from a peer.
- An RSA key signs `rsa-sha2-256`; an agent must be asked for that algorithm. `ssh-rsa` (SHA-1) is not supported.
- A peer presenting this side's own public key is refused, so a side cannot dial itself.
- The id is the key, not a name: replacing a key is another id, and a rotation goes through `TrustStore`.
- Removing a peer from a store does not end running connections.
- `Error` and `Trust` are `#[non_exhaustive]`: a `match` needs a `_` arm.
