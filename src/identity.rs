use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use std::io::{self, Read as _};
use std::path::Path;

use coqui_peer::file::{self, Access};
use coqui_peer::{KeyMaterial, PeerId, Random};
use signature::Signer as _;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, Signature};
use zeroize::Zeroizing;

use crate::algorithm::Algorithm;
use crate::error::Error;
use crate::handshake::METHOD;

/// The label a [`KeyMaterial`] of this method carries: the key as OpenSSH's wire format holds it.
const KEY_LABEL: &str = "SSH PUBLIC KEY";

/// The most bytes [`Identity::read`] reads from a key file: a 16 KiB RSA key is under 14 KiB.
pub const MAX_KEY_FILE: usize = 64 * 1024;

type Callback = dyn Fn(&[u8], Algorithm) -> Result<Signature, Error> + Send + Sync;

enum Signing {
    Key(Box<PrivateKey>),
    Callback(Box<Callback>),
}

struct Inner {
    public: PublicKey,
    /// The key as OpenSSH's wire format holds it, which its fingerprint hashes.
    blob: Vec<u8>,
    algorithm: Algorithm,
    signing: Signing,
}

/// A peer's OpenSSH key: the key it signs with, and the identity itself. Cloning shares it.
///
/// The key is an `ssh-ed25519`, `ecdsa-sha2-nistp256` or RSA key, read from an unencrypted OpenSSH
/// private key file, or held elsewhere (an SSH agent) behind a signing callback. Its id is the
/// SHA-256 of its public key's wire encoding, the bytes `ssh-keygen -lf` hashes, so
/// `SHA256:<base64>` there is the same value as `sha256:<hex>` here.
#[derive(Clone)]
pub struct Identity(Arc<Inner>);

/// The public key's canonical wire encoding.
pub(crate) fn blob_of(public: &PublicKey) -> Result<Vec<u8>, Error> {
    public.to_bytes().map_err(|_| Error::Key)
}

/// The trust store's form of a proven key: its wire encoding.
pub(crate) fn key_material(blob: &[u8]) -> KeyMaterial {
    KeyMaterial {
        method: METHOD.to_owned(),
        label: KEY_LABEL.to_owned(),
        bytes: blob.to_vec(),
    }
}

impl Identity {
    fn new(public: PublicKey, signing: Signing) -> Result<Self, Error> {
        if !crate::algorithm::key_is_sound(&public) {
            return Err(Error::Key);
        }
        let algorithm = Algorithm::of_key(&public).ok_or(Error::Key)?;
        let blob = blob_of(&public)?;
        Ok(Self(Arc::new(Inner {
            public,
            blob,
            algorithm,
            signing,
        })))
    }

    /// An identity that signs with `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] when the key is encrypted or of a type other than Ed25519, ECDSA P-256 or
    /// RSA.
    pub fn from_private_key(key: PrivateKey) -> Result<Self, Error> {
        if key.is_encrypted() {
            return Err(Error::Key);
        }
        Self::new(key.public_key().clone(), Signing::Key(Box::new(key)))
    }

    /// The key in an unencrypted OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`), as
    /// `ssh-keygen` writes it.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] when it is not such a key.
    pub fn from_openssh(text: &str) -> Result<Self, Error> {
        let key = PrivateKey::from_openssh(text).map_err(|_| Error::Key)?;
        Self::from_private_key(key)
    }

    /// An identity whose private key is held elsewhere, such as an SSH agent: `public` is its
    /// public key, and `sign` gives a signature of a message in the algorithm it is asked for.
    ///
    /// The handshake calls `sign` once, on the thread that drives it, and checks that its
    /// signature is of that algorithm and verifies under `public`; a callback that blocks on an
    /// agent blocks that thread. The algorithm is [`Algorithm::RsaSha256`] for an RSA key.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] when `public` is of a type other than Ed25519, ECDSA P-256 or RSA.
    pub fn with_signer(
        public: PublicKey,
        sign: impl Fn(&[u8], Algorithm) -> Result<Signature, Error> + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        Self::new(public, Signing::Callback(Box::new(sign)))
    }

    /// A new `ssh-ed25519` key from the operating system's generator.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the generator fails.
    pub fn generate() -> Result<Self, Error> {
        Self::generate_with(&crate::random())
    }

    /// A new `ssh-ed25519` key from `random`, which must be cryptographically secure.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the source fails.
    pub fn generate_with(random: &Random) -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0u8; 32]);
        random.fill(&mut *seed).map_err(|_| Error::Random)?;
        let keypair = Ed25519Keypair::from_seed(&seed);
        let key = PrivateKey::new(KeypairData::from(keypair), "").map_err(|_| Error::Key)?;
        Self::from_private_key(key)
    }

    /// The key in the file at `path`, or `None` when there is no file.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] when it cannot be read, and of kind `PermissionDenied` on Unix when group or others can
    /// read the file, as OpenSSH refuses such a key; [`Error::TooLong`] over [`MAX_KEY_FILE`] bytes;
    /// [`Error::Key`] when it is not such a key. (To read a key from somewhere else, give its text to
    /// [`from_openssh`](Identity::from_openssh).) A key of fewer than 2048 bits is outside the default
    /// [`Profile`](crate::Profile) a peer holds, and is refused there.
    pub fn read(path: &Path) -> Result<Option<Self>, Error> {
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let metadata = file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the key file is readable by others",
                )
                .into());
            }
        }
        if metadata.len() > MAX_KEY_FILE as u64 {
            return Err(Error::TooLong);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            MAX_KEY_FILE.min(metadata.len() as usize),
        ));
        (&mut file)
            .take(MAX_KEY_FILE as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_KEY_FILE {
            return Err(Error::TooLong);
        }
        let text = core::str::from_utf8(&bytes).map_err(|_| Error::Key)?;
        Self::from_openssh(text).map(Some)
    }

    /// The key as OpenSSH private key text with LF line endings, zeroed when dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Key`] when it cannot be encoded, or the identity holds no private key.
    pub fn to_openssh(&self) -> Result<Zeroizing<alloc::string::String>, Error> {
        match &self.0.signing {
            Signing::Key(key) => key.to_openssh(LineEnding::LF).map_err(|_| Error::Key),
            Signing::Callback(_) => Err(Error::Key),
        }
    }

    /// Writes the key to a new file at `path`, creating its parents. It never replaces a file.
    /// The file is mode `0600` on Unix; on Windows it inherits its directory's ACL.
    ///
    /// # Errors
    ///
    /// [`Error::Io`], of kind `AlreadyExists` when the file exists; [`Error::Key`] as
    /// [`to_openssh`](Identity::to_openssh).
    pub fn write_new(&self, path: &Path) -> Result<(), Error> {
        let text = self.to_openssh()?;
        file::write_new(path, text.as_bytes(), Access::OwnerOnly)?;
        Ok(())
    }

    /// The key in the file at `path`, generating an `ssh-ed25519` key and writing it when there is
    /// none. Of concurrent creators one wins, and the others read its key.
    ///
    /// # Errors
    ///
    /// As [`read`](Identity::read), [`generate`](Identity::generate) and
    /// [`write_new`](Identity::write_new).
    pub fn open_or_create(path: &Path) -> Result<Self, Error> {
        if let Some(identity) = Self::read(path)? {
            return Ok(identity);
        }
        let identity = Self::generate()?;
        match identity.write_new(path) {
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {
                Self::read(path)?.ok_or(Error::Key)
            }
            Err(error) => Err(error),
            Ok(()) => Ok(identity),
        }
    }

    /// This peer's id: the SHA-256 of the public key's wire encoding.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        PeerId::of(&self.0.blob)
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.0.public
    }

    /// The public key as OpenSSH's wire format holds it, which the handshake sends.
    #[must_use]
    pub fn wire_key(&self) -> &[u8] {
        &self.0.blob
    }

    /// The public key as a trust store holds it: method `ssh`, label `SSH PUBLIC KEY`.
    #[must_use]
    pub fn key_material(&self) -> KeyMaterial {
        key_material(&self.0.blob)
    }

    /// The algorithm this identity signs with.
    #[must_use]
    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm
    }

    /// Whether this identity holds its private key, and not a signing callback.
    #[must_use]
    pub fn holds_private_key(&self) -> bool {
        matches!(self.0.signing, Signing::Key(_))
    }

    /// A signature of `message`, encoded as the wire holds it, that verifies under this
    /// identity's public key.
    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let signature = match &self.0.signing {
            Signing::Key(key) => match key.key_data() {
                KeypairData::Rsa(pair) => (pair, Some(HashAlg::Sha256)).try_sign(message),
                _ => key.try_sign(message),
            }
            .map_err(|_| Error::Signer)?,
            Signing::Callback(sign) => sign(message, self.0.algorithm)?,
        };
        if Algorithm::of_signature(&signature) != Some(self.0.algorithm) {
            return Err(Error::Signer);
        }
        crate::algorithm::verify(&self.0.public, message, &signature).map_err(|_| Error::Signer)?;
        Vec::<u8>::try_from(signature).map_err(|_| Error::Signer)
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Identity")
            .field(&self.peer_id())
            .finish()
    }
}
