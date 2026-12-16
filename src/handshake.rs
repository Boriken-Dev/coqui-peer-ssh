use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::net::SocketAddr;

use coqui_peer::{Established, Framing, Handshake, KeyMaterial, Method, Random};
use ssh_key::{PublicKey, Signature};

use crate::algorithm::{Algorithm, Outside, Profile};
use crate::error::Error;
use crate::identity::{Identity, blob_of, key_material};
use crate::trust::Trust;
use crate::wire::{
    ANSWER, CONFIRM, NONCE_LEN, OFFER, ROLE_INITIATOR, ROLE_RESPONDER, Reader, VERSION, field,
    transcript,
};

/// The method name: the `<method>` of `coqui-peer-<method>`, under which a trust store keeps the
/// keys of this method.
pub const METHOD: &str = "ssh";

/// The operating system's generator as a [`Random`].
#[must_use]
pub fn random() -> Random {
    Random::from_fn(|out| getrandom::fill(out).map_err(|_| coqui_peer::Error::Random))
}

/// What a completed run of the SSH method yields: the proof of who the peer is, and nothing that
/// protects what follows.
///
/// This method encrypts nothing and adds no session key. [`Established::key`] is the peer's public
/// key material, for a `TrustStore`, as in the other methods; this type is what says that nothing
/// is protected, and everything the caller sends after the handshake travels as it chooses to send it. The
/// handshake authenticates keys and does not protect the channel it ran on: without a
/// [binding](SshHandshake::bind), a party carrying the connection can forward
/// both sides' messages unchanged and then speak for either, and with one it can still read and
/// change everything after them. Run it under an encrypted transport, bound to it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Plaintext {
    /// What the peer presented that was outside the [`Profile`], when the profile reports and
    /// does not refuse. Empty otherwise.
    pub outside: Vec<Outside>,
    /// Whether the run was bound to a channel, with [`SshHandshake::bind`]. An empty binding is
    /// none. A caller that needs the run bound checks this.
    pub bound: bool,
}

struct Config {
    identity: Identity,
    responders: Option<Trust>,
    initiators: Option<Trust>,
    profile: Profile,
    random: Random,
    purpose: Vec<u8>,
}

/// The SSH-key method: an [`Identity`], whom it admits in each role, and the [`Profile`] its
/// peer's key and signature are compared against. Cloning shares it.
///
/// ```
/// use coqui_peer::{Handshake, Method};
/// use coqui_peer_ssh::{Identity, Ssh, Trust};
///
/// # fn main() -> Result<(), coqui_peer_ssh::Error> {
/// let (dialer, listener) = (Identity::generate()?, Identity::generate()?);
/// let client = Ssh::builder(dialer.clone())
///     .responders(Trust::pinned([listener.peer_id()]))
///     .build();
/// let server = Ssh::builder(listener.clone())
///     .initiators(Trust::pinned([dialer.peer_id()]))
///     .build();
///
/// let (mut dialing, mut listening) = (client.initiate()?, server.respond(None)?);
/// while !(dialing.is_complete() && listening.is_complete()) {
///     while let Some(message) = dialing.transmit()? {
///         listening.receive(&message)?;
///     }
///     while let Some(message) = listening.transmit()? {
///         dialing.receive(&message)?;
///     }
/// }
/// assert_eq!(dialing.finish()?.peer, listener.peer_id());
/// assert_eq!(listening.finish()?.peer, dialer.peer_id());
/// # Ok(())
/// # }
/// ```
#[derive(Clone)]
pub struct Ssh(Arc<Config>);

/// Collects what a method of [`Ssh`] needs; [`build`](SshBuilder::build) makes it.
#[derive(Debug)]
#[must_use]
pub struct SshBuilder {
    identity: Identity,
    responders: Option<Trust>,
    initiators: Option<Trust>,
    profile: Profile,
    random: Option<Random>,
    purpose: Vec<u8>,
}

impl SshBuilder {
    /// Whom [`initiate`](Method::initiate) admits as the responder. Without it the method cannot
    /// dial.
    pub fn responders(mut self, trust: Trust) -> Self {
        self.responders = Some(trust);
        self
    }

    /// Whom [`respond`](Method::respond) admits as the initiator. Without it the method cannot
    /// accept.
    pub fn initiators(mut self, trust: Trust) -> Self {
        self.initiators = Some(trust);
        self
    }

    /// What the peer's key and signature are compared against; [`Profile::default`] otherwise.
    pub fn profile(mut self, profile: Profile) -> Self {
        self.profile = profile;
        self
    }

    /// Where nonces come from; the operating system by default. It must be cryptographically
    /// secure: a repeated nonce lets a recorded signature be replayed. A fixed source is for test
    /// vectors.
    pub fn random(mut self, random: Random) -> Self {
        self.random = Some(random);
        self
    }

    /// What this method is for: an application label, signed into every transcript and never sent,
    /// so a proof made for one use does not stand for another (`"example.org file sync"`). Both
    /// ends must give the same bytes, or the run fails with [`Error::BadProof`]. Empty, the default,
    /// is none. A value of 4 GiB or more is [`Error::TooLong`] when a handshake signs.
    pub fn purpose(mut self, purpose: impl Into<Vec<u8>>) -> Self {
        self.purpose = purpose.into();
        self
    }

    /// The method.
    #[must_use]
    pub fn build(self) -> Ssh {
        Ssh(Arc::new(Config {
            identity: self.identity,
            responders: self.responders,
            initiators: self.initiators,
            profile: self.profile,
            random: self.random.unwrap_or_else(random),
            purpose: self.purpose,
        }))
    }
}

impl Ssh {
    /// A builder for the method that proves `identity`.
    pub fn builder(identity: Identity) -> SshBuilder {
        SshBuilder {
            identity,
            responders: None,
            initiators: None,
            profile: Profile::default(),
            random: None,
            purpose: Vec::new(),
        }
    }

    /// This method's identity.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.0.identity
    }

    /// The purpose label signed into every transcript; empty when there is none.
    #[must_use]
    pub fn purpose(&self) -> &[u8] {
        &self.0.purpose
    }

    /// The profile the peer's key and signature are compared against.
    #[must_use]
    pub fn profile(&self) -> &Profile {
        &self.0.profile
    }
}

impl fmt::Debug for Ssh {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Ssh")
            .field("identity", &self.0.identity)
            .field("responders", &self.0.responders)
            .field("initiators", &self.0.initiators)
            .field("profile", &self.0.profile)
            .finish_non_exhaustive()
    }
}

impl Method for Ssh {
    type Handshake = SshHandshake;

    fn name(&self) -> &'static str {
        METHOD
    }

    /// Starts a handshake as the side that dials; its first message is ready to
    /// [`transmit`](Handshake::transmit).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without [`responders`](SshBuilder::responders),
    /// [`Error::Random`] when the generator fails.
    fn initiate(&self) -> Result<SshHandshake, Error> {
        if self.0.responders.is_none() {
            return Err(Error::Unsupported);
        }
        let nonce = nonce(&self.0.random)?;
        let mut message = alloc::vec![VERSION, OFFER];
        message.extend_from_slice(&nonce);
        field(&mut message, self.0.identity.wire_key());
        let mut handshake = SshHandshake::new(self.0.clone(), None, State::AwaitAnswer { nonce });
        handshake.outbound.push_back(message);
        Ok(handshake)
    }

    /// Starts a handshake as the side that accepts. `source` goes with a waiting entry.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without [`initiators`](SshBuilder::initiators).
    fn respond(&self, source: Option<SocketAddr>) -> Result<SshHandshake, Error> {
        if self.0.initiators.is_none() {
            return Err(Error::Unsupported);
        }
        Ok(SshHandshake::new(self.0.clone(), source, State::AwaitOffer))
    }
}

fn nonce(random: &Random) -> Result<[u8; NONCE_LEN], Error> {
    let mut nonce = [0u8; NONCE_LEN];
    random.fill(&mut nonce).map_err(|_| Error::Random)?;
    Ok(nonce)
}

/// The peer's key as received: parsed, and in the one encoding its id is the hash of.
struct Peer {
    blob: Vec<u8>,
    key: PublicKey,
}

impl Peer {
    fn parse(blob: &[u8], own: &Identity) -> Result<Self, Error> {
        let key = PublicKey::from_bytes(blob).map_err(|_| Error::Malformed)?;
        if blob_of(&key)? != blob {
            return Err(Error::Malformed);
        }
        if !crate::algorithm::key_is_sound(&key) {
            return Err(Error::Malformed);
        }
        // A peer presenting this side's own key is a reflection, or this side dialling itself.
        if blob == own.wire_key() {
            return Err(Error::Malformed);
        }
        Ok(Self {
            blob: blob.to_vec(),
            key,
        })
    }
}

enum State {
    AwaitOffer,
    AwaitAnswer {
        nonce: [u8; NONCE_LEN],
    },
    AwaitConfirm {
        nonce_initiator: [u8; NONCE_LEN],
        nonce_responder: [u8; NONCE_LEN],
        peer: Box<Peer>,
        outside: Vec<Outside>,
    },
    Done,
    Failed,
}

/// One run of the [`Ssh`] method, driven by the caller. `Output` is [`Plaintext`].
pub struct SshHandshake {
    config: Arc<Config>,
    source: Option<SocketAddr>,
    state: State,
    binding: Vec<u8>,
    outbound: VecDeque<Vec<u8>>,
    result: Option<(KeyMaterial, Plaintext)>,
}

impl SshHandshake {
    /// Binds this run to `binding`, a value of the transport both ends can read: a TLS exporter
    /// value, or Noise's handshake hash, when each end terminates that channel itself.
    ///
    /// The value is signed in the transcript and never sent, so two ends holding different values
    /// (a relay joining two channels) fail with [`Error::BadProof`]. Both ends must give the same
    /// bytes, and an empty binding is none. It belongs to this handshake, so one [`Ssh`] serves
    /// many channels. Without a binding the handshake authenticates keys and nothing else: it does
    /// not protect the channel it ran on.
    ///
    /// # Errors
    ///
    /// [`Error::State`] once this side has received its first message, or the answer for an
    /// initiator: the transcript is fixed by then. [`Error::TooLong`] for 4 GiB or more.
    pub fn bind(mut self, binding: &[u8]) -> Result<Self, Error> {
        if !matches!(self.state, State::AwaitOffer | State::AwaitAnswer { .. }) {
            return Err(Error::State);
        }
        crate::wire::checked_len(binding.len())?;
        self.binding = binding.to_vec();
        Ok(self)
    }

    const fn new(config: Arc<Config>, source: Option<SocketAddr>, state: State) -> Self {
        Self {
            config,
            source,
            state,
            binding: Vec::new(),
            outbound: VecDeque::new(),
            result: None,
        }
    }

    /// Verifies the peer's signature over `message` and compares its algorithm with the profile.
    fn verify(
        &self,
        peer: &Peer,
        message: &[u8],
        signature: &[u8],
        outside: &mut Vec<Outside>,
    ) -> Result<(), Error> {
        let received = signature;
        let signature = Signature::try_from(signature).map_err(|_| Error::Malformed)?;
        // One encoding per signature: a padded integer or bytes after it would be a second spelling
        // of the same proof.
        if !crate::algorithm::signature_is_canonical(&signature, received) {
            return Err(Error::Malformed);
        }
        let algorithm = Algorithm::of_signature(&signature).ok_or(Error::UnknownAlgorithm)?;
        let profile = &self.config.profile;
        profile.check_algorithm(algorithm, outside)?;
        crate::algorithm::verify(&peer.key, message, &signature)
    }

    /// Whether the peer is admitted, asked only once its proof verified.
    fn admit(
        &self,
        peer: &Peer,
        trust: Option<&Trust>,
        waiting: bool,
    ) -> Result<KeyMaterial, Error> {
        let trust = trust.ok_or(Error::Unsupported)?;
        let material = key_material(&peer.blob);
        if trust.admits(&material, waiting.then_some(self.source)) {
            Ok(material)
        } else {
            Err(Error::Untrusted)
        }
    }

    fn finish_with(&mut self, peer_key: KeyMaterial, outside: Vec<Outside>) {
        let bound = !self.binding.is_empty();
        self.result = Some((peer_key, Plaintext { outside, bound }));
        self.state = State::Done;
    }

    fn step(&mut self, input: &[u8]) -> Result<(), Error> {
        let config = self.config.clone();
        let identity = &config.identity;
        match core::mem::replace(&mut self.state, State::Failed) {
            State::AwaitOffer => {
                let mut reader = Reader::open(input, OFFER)?;
                let nonce_initiator = reader.nonce()?;
                let blob = reader.string()?;
                reader.end()?;
                let peer = Box::new(Peer::parse(blob, identity)?);
                let mut outside = Vec::new();
                config.profile.check_key(&peer.key, &mut outside)?;
                let nonce_responder = nonce(&config.random)?;
                let signed = transcript(
                    ROLE_RESPONDER,
                    &nonce_initiator,
                    &nonce_responder,
                    &peer.blob,
                    identity.wire_key(),
                    &config.purpose,
                    &self.binding,
                )?;
                let signature = identity.sign(&signed)?;
                let mut message = alloc::vec![VERSION, ANSWER];
                message.extend_from_slice(&nonce_responder);
                field(&mut message, identity.wire_key());
                field(&mut message, &signature);
                self.outbound.push_back(message);
                self.state = State::AwaitConfirm {
                    nonce_initiator,
                    nonce_responder,
                    peer,
                    outside,
                };
            }
            State::AwaitAnswer {
                nonce: nonce_initiator,
            } => {
                let mut reader = Reader::open(input, ANSWER)?;
                let nonce_responder = reader.nonce()?;
                let blob = reader.string()?;
                let signature = reader.string()?;
                reader.end()?;
                let peer = Peer::parse(blob, identity)?;
                let mut outside = Vec::new();
                config.profile.check_key(&peer.key, &mut outside)?;
                let signed = transcript(
                    ROLE_RESPONDER,
                    &nonce_initiator,
                    &nonce_responder,
                    identity.wire_key(),
                    &peer.blob,
                    &config.purpose,
                    &self.binding,
                )?;
                self.verify(&peer, &signed, signature, &mut outside)?;
                let material = self.admit(&peer, config.responders.as_ref(), false)?;
                let signed = transcript(
                    ROLE_INITIATOR,
                    &nonce_initiator,
                    &nonce_responder,
                    identity.wire_key(),
                    &peer.blob,
                    &config.purpose,
                    &self.binding,
                )?;
                let signature = identity.sign(&signed)?;
                let mut message = alloc::vec![VERSION, CONFIRM];
                field(&mut message, &signature);
                self.outbound.push_back(message);
                self.finish_with(material, outside);
            }
            State::AwaitConfirm {
                nonce_initiator,
                nonce_responder,
                peer,
                mut outside,
            } => {
                let mut reader = Reader::open(input, CONFIRM)?;
                let signature = reader.string()?;
                reader.end()?;
                let signed = transcript(
                    ROLE_INITIATOR,
                    &nonce_initiator,
                    &nonce_responder,
                    &peer.blob,
                    identity.wire_key(),
                    &config.purpose,
                    &self.binding,
                )?;
                self.verify(&peer, &signed, signature, &mut outside)?;
                let material = self.admit(&peer, config.initiators.as_ref(), true)?;
                self.finish_with(material, outside);
            }
            State::Done | State::Failed => return Err(Error::State),
        }
        Ok(())
    }
}

impl fmt::Debug for SshHandshake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshHandshake")
            .field("complete", &self.is_complete())
            .finish_non_exhaustive()
    }
}

impl Handshake for SshHandshake {
    type Output = Plaintext;
    type Error = Error;

    fn framing(&self) -> Framing {
        Framing::Message
    }

    fn receive(&mut self, input: &[u8]) -> Result<(), Error> {
        let result = self.step(input);
        if result.is_err() {
            // Nothing queued for a failed exchange leaves, and no result stays behind.
            self.outbound.clear();
            self.result = None;
        }
        result
    }

    fn transmit(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if matches!(self.state, State::Failed) {
            return Err(Error::State);
        }
        Ok(self.outbound.pop_front())
    }

    fn is_complete(&self) -> bool {
        matches!(self.state, State::Done) && self.outbound.is_empty()
    }

    fn finish(self) -> Result<Established<Plaintext>, Error> {
        if !self.is_complete() {
            return Err(Error::State);
        }
        let (key, session) = self.result.ok_or(Error::State)?;
        Ok(Established {
            peer: key.id(),
            key: Some(key),
            session,
        })
    }
}
