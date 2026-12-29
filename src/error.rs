use core::fmt;
use std::io;

use crate::algorithm::Outside;

/// Why a handshake, a key or an identity's storage failed.
///
/// `Display` is one lowercase clause and never quotes a key, a signature or a path.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// A handshake message is not valid here: its length, its version or tag, a key that is not in
    /// its canonical encoding, the peer presenting this side's own key, or its place in the exchange.
    Malformed,
    /// The peer's signature does not verify over the transcript of this run.
    BadProof,
    /// The peer proved its key, and [`Trust`](crate::Trust) does not admit it.
    Untrusted,
    /// This method has no [`Trust`](crate::Trust) configured for that role.
    Unsupported,
    /// The handshake is over, or a step came out of its place: [`finish`] before the end.
    ///
    /// [`finish`]: coqui_peer::Handshake::finish
    State,
    /// The random source failed.
    Random,
    /// A value is 4 GiB or longer, more than a `string` of the wire holds.
    TooLong,
    /// The text or bytes are not an unencrypted OpenSSH private key of a type this crate signs
    /// with, or the key cannot be written.
    Key,
    /// The signer did not give a signature of the requested algorithm that verifies under this
    /// identity's public key.
    Signer,
    /// The key or the signature is of an algorithm this crate cannot verify.
    UnknownAlgorithm,
    /// The peer's key or signature is outside the [`Profile`](crate::Profile), which refuses it.
    OutsideProfile(Outside),
    /// The storage an identity is kept in failed: its own error, unchanged.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "the message is not valid here",
            Self::BadProof => "the peer's signature does not verify",
            Self::Untrusted => "the peer proved its key and is not trusted",
            Self::Unsupported => "this method is not configured for that role",
            Self::State => "this step is out of its place in the handshake",
            Self::Random => "the random source failed",
            Self::TooLong => "a value is too long for the wire",
            Self::Key => "not an unencrypted OpenSSH private key of a supported type",
            Self::Signer => "the signer did not give a valid signature",
            Self::UnknownAlgorithm => "the key or signature algorithm cannot be verified",
            Self::OutsideProfile(_) => "the peer's key or signature is outside the profile",
            Self::Io(_) => "an identity's storage failed",
        })
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::OutsideProfile(outside) => Some(outside),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
