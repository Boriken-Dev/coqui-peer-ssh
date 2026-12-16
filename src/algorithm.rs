use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::str::FromStr;

use ssh_key::public::KeyData;
use ssh_key::{EcdsaCurve, HashAlg, PublicKey, Signature};

use crate::error::Error;

/// A signature algorithm this crate signs and verifies, by its SSH name.
///
/// A key of one type signs with the algorithm of its type: `ssh-ed25519` keys with
/// [`Ed25519`](Algorithm::Ed25519), `ecdsa-sha2-nistp256` keys with
/// [`EcdsaNistP256`](Algorithm::EcdsaNistP256), and `ssh-rsa` keys with
/// [`RsaSha256`](Algorithm::RsaSha256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Algorithm {
    /// `ssh-ed25519`.
    Ed25519,
    /// `ecdsa-sha2-nistp256`.
    EcdsaNistP256,
    /// `rsa-sha2-256`: RSASSA-PKCS1-v1_5 with SHA-256, as RFC 8332 names it.
    RsaSha256,
    /// `rsa-sha2-512`: the same with SHA-512.
    RsaSha512,
}

impl Algorithm {
    /// The name a signature of this algorithm carries on the wire.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaNistP256 => "ecdsa-sha2-nistp256",
            Self::RsaSha256 => "rsa-sha2-256",
            Self::RsaSha512 => "rsa-sha2-512",
        }
    }

    /// Whether two algorithms are of one key type: the two RSA ones are.
    pub(crate) fn same_key(self, other: Self) -> bool {
        self.key_name() == other.key_name()
    }

    /// The name of the key type this algorithm signs with.
    pub(crate) const fn key_name(self) -> &'static str {
        match self {
            Self::RsaSha256 | Self::RsaSha512 => "ssh-rsa",
            other => other.name(),
        }
    }

    /// The algorithm of a signature, or `None` for one this crate does not verify.
    pub(crate) fn of_signature(signature: &Signature) -> Option<Self> {
        match signature.algorithm() {
            ssh_key::Algorithm::Ed25519 => Some(Self::Ed25519),
            ssh_key::Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            } => Some(Self::EcdsaNistP256),
            ssh_key::Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            } => Some(Self::RsaSha256),
            ssh_key::Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            } => Some(Self::RsaSha512),
            _ => None,
        }
    }

    /// The algorithm a key of this type signs with, or `None` for a type this crate does not use.
    pub(crate) fn of_key(key: &PublicKey) -> Option<Self> {
        match key.key_data() {
            KeyData::Ed25519(_) => Some(Self::Ed25519),
            KeyData::Ecdsa(key) if key.curve() == EcdsaCurve::NistP256 => Some(Self::EcdsaNistP256),
            KeyData::Rsa(_) => Some(Self::RsaSha256),
            _ => None,
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

impl FromStr for Algorithm {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        [
            Self::Ed25519,
            Self::EcdsaNistP256,
            Self::RsaSha256,
            Self::RsaSha512,
        ]
        .into_iter()
        .find(|algorithm| algorithm.name() == text)
        .ok_or(Error::UnknownAlgorithm)
    }
}

/// What happens to a peer's key or signature that a [`Profile`] does not accept.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum OnOutside {
    /// The handshake fails with [`Error::OutsideProfile`].
    #[default]
    Refuse,
    /// The handshake goes on, and [`Plaintext::outside`](crate::Plaintext::outside) lists what was
    /// outside, for the host to judge.
    Report,
}

/// A value compared against a [`Profile`] and found outside it, as data.
///
/// `Display` reads `outside profile P: S is V; P accepts R`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outside {
    /// The profile's name.
    pub profile: String,
    /// The setting of the profile: `algorithms` or `rsa_bits`.
    pub setting: &'static str,
    /// What the peer presented, as text: an algorithm name or a bit count.
    pub value: String,
    /// What the profile accepts, as text: algorithm names, or `min..=max`.
    pub accepts: String,
}

impl fmt::Display for Outside {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "outside profile {}: {} is {}; {} accepts {}",
            self.profile, self.setting, self.value, self.profile, self.accepts
        )
    }
}

impl core::error::Error for Outside {}

/// Which keys and signatures a side accepts from its peer: named data a person edits, and what
/// happens to a value outside it.
///
/// The default profile accepts `ssh-ed25519`, `ecdsa-sha2-nistp256` and `rsa-sha2-256`
/// signatures, and RSA keys of 2048 to 8192 bits, and refuses anything else.
///
/// ```
/// use coqui_peer_ssh::{Algorithm, OnOutside, Profile};
///
/// let mut profile = Profile::named("only-ed25519");
/// profile.algorithms = vec![Algorithm::Ed25519];
/// profile.on_outside = OnOutside::Report;
/// assert_eq!(profile.algorithms, [Algorithm::Ed25519]);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Profile {
    /// The name a report of a value outside the profile carries.
    pub name: String,
    /// The signature algorithms accepted. An empty list accepts none.
    pub algorithms: Vec<Algorithm>,
    /// The fewest bits of an RSA key accepted.
    pub min_rsa_bits: u32,
    /// The most bits of an RSA key accepted. The `rsa` crate refuses keys over 8192 bits, so a larger
    /// maximum does not admit them.
    pub max_rsa_bits: u32,
    /// What a value outside the profile does.
    pub on_outside: OnOutside,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            name: "default".to_owned(),
            algorithms: alloc::vec![
                Algorithm::Ed25519,
                Algorithm::EcdsaNistP256,
                Algorithm::RsaSha256
            ],
            min_rsa_bits: 2048,
            max_rsa_bits: 8192,
            on_outside: OnOutside::Refuse,
        }
    }
}

impl Profile {
    /// The default profile under another name.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..Self::default()
        }
    }

    fn accepted_names(&self) -> String {
        self.algorithms
            .iter()
            .map(|algorithm| algorithm.name())
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn judge(&self, outside: Outside, found: &mut Vec<Outside>) -> Result<(), Error> {
        match self.on_outside {
            OnOutside::Refuse => Err(Error::OutsideProfile(outside)),
            OnOutside::Report => {
                if !found.contains(&outside) {
                    found.push(outside);
                }
                Ok(())
            }
        }
    }

    /// Compares a signature algorithm with the profile.
    pub(crate) fn check_algorithm(
        &self,
        algorithm: Algorithm,
        found: &mut Vec<Outside>,
    ) -> Result<(), Error> {
        if self.algorithms.contains(&algorithm) {
            return Ok(());
        }
        let accepts = self.accepted_names();
        self.judge(
            Outside {
                profile: self.name.clone(),
                setting: "algorithms",
                value: algorithm.name().to_owned(),
                accepts,
            },
            found,
        )
    }

    /// Compares a key with the profile: its type must be one that some accepted algorithm signs
    /// with, and an RSA key must be of an accepted size. A type this crate cannot verify is
    /// [`Error::UnknownAlgorithm`].
    pub(crate) fn check_key(&self, key: &PublicKey, found: &mut Vec<Outside>) -> Result<(), Error> {
        let kind = Algorithm::of_key(key).ok_or(Error::UnknownAlgorithm)?;
        if !self
            .algorithms
            .iter()
            .any(|algorithm| algorithm.same_key(kind))
        {
            let accepts = self.accepted_names();
            self.judge(
                Outside {
                    profile: self.name.clone(),
                    setting: "algorithms",
                    value: kind.key_name().to_owned(),
                    accepts,
                },
                found,
            )?;
        }
        self.check_rsa_size(key, found)
    }

    fn check_rsa_size(&self, key: &PublicKey, found: &mut Vec<Outside>) -> Result<(), Error> {
        let KeyData::Rsa(rsa) = key.key_data() else {
            return Ok(());
        };
        let bits = modulus_bits(rsa.n().as_bytes());
        if (self.min_rsa_bits..=self.max_rsa_bits).contains(&bits) {
            return Ok(());
        }
        self.judge(
            Outside {
                profile: self.name.clone(),
                setting: "rsa_bits",
                value: bits.to_string(),
                accepts: alloc::format!("{}..={}", self.min_rsa_bits, self.max_rsa_bits),
            },
            found,
        )
    }
}

/// Whether a public key is one a proof can mean something under: an Ed25519 key that is neither
/// of small order nor a non-canonical encoding, and an ECDSA key as an uncompressed point (a
/// compressed one is a second encoding, and so a second id, of the same key).
pub(crate) fn key_is_sound(key: &PublicKey) -> bool {
    match key.key_data() {
        KeyData::Ed25519(key) => {
            let bytes: &[u8; 32] = &key.0;
            !is_non_canonical(bytes)
                && ed25519_dalek::VerifyingKey::from_bytes(bytes).is_ok_and(|key| !key.is_weak())
        }
        KeyData::Ecdsa(key) => key.as_sec1_bytes().first() == Some(&0x04),
        _ => true,
    }
}

/// The length in bits of a modulus: ssh-key rounds it up to whole bytes.
fn modulus_bits(modulus: &[u8]) -> u32 {
    let digits = modulus.iter().skip_while(|byte| **byte == 0);
    let bytes = digits.clone().count();
    let Some(lead) = digits.copied().next() else {
        return 0;
    };
    let bits = bytes * 8 - lead.leading_zeros() as usize;
    u32::try_from(bits).unwrap_or(u32::MAX)
}

/// An encoding whose y coordinate is not below 2^255 - 19, which a decompressor reads as y - p.
fn is_non_canonical(bytes: &[u8; 32]) -> bool {
    bytes[31] & 0x7f == 0x7f && bytes[1..31].iter().all(|byte| *byte == 0xff) && bytes[0] >= 0xed
}

/// Verifies `signature` over `message` under `key`. Ed25519 is checked strictly: a signature
/// whose `R` is of small order, or whose `S` is not reduced, is refused.
pub(crate) fn verify(key: &PublicKey, message: &[u8], signature: &Signature) -> Result<(), Error> {
    if let KeyData::Ed25519(key) = key.key_data() {
        let key = ed25519_dalek::VerifyingKey::from_bytes(&key.0).map_err(|_| Error::BadProof)?;
        let bytes: &[u8; 64] = signature
            .as_bytes()
            .try_into()
            .map_err(|_| Error::BadProof)?;
        let signature = ed25519_dalek::Signature::from_bytes(bytes);
        return key
            .verify_strict(message, &signature)
            .map_err(|_| Error::BadProof);
    }
    signature::Verifier::verify(key, message, signature).map_err(|_| Error::BadProof)
}

/// Whether an SSH signature is written the one way it can be: its bytes are the encoding of the
/// parsed signature, and an ECDSA signature's two integers (RFC 5656) carry no redundant leading
/// zero byte, which ssh-key keeps as received.
pub(crate) fn signature_is_canonical(signature: &Signature, received: &[u8]) -> bool {
    let Ok(encoded) = Vec::<u8>::try_from(signature.clone()) else {
        return false;
    };
    if encoded != received {
        return false;
    }
    if !matches!(signature.algorithm(), ssh_key::Algorithm::Ecdsa { .. }) {
        return true;
    }
    let mut rest = signature.as_bytes();
    for _ in 0..2 {
        let Some((length, tail)) = rest.split_first_chunk::<4>() else {
            return false;
        };
        let length = u32::from_be_bytes(*length) as usize;
        if tail.len() < length || length == 0 {
            return false;
        }
        let (integer, tail) = tail.split_at(length);
        if integer[0] >= 0x80 || (integer[0] == 0 && (length == 1 || integer[1] < 0x80)) {
            return false;
        }
        rest = tail;
    }
    rest.is_empty()
}

#[cfg(test)]
mod tests {
    use ssh_key::Mpint;
    use ssh_key::public::{KeyData, RsaPublicKey};

    use super::*;

    /// An RSA key whose modulus is `bits` long, with a top bit set where it must be.
    fn rsa_of_bits(bits: usize) -> PublicKey {
        let mut modulus = alloc::vec![0xffu8; bits.div_ceil(8)];
        modulus[0] = 0xffu8 >> (modulus.len() * 8 - bits);
        if modulus[0] >= 0x80 {
            modulus.insert(0, 0);
        }
        let public = RsaPublicKey::new(
            Mpint::from_bytes(&[1, 0, 1]).unwrap(),
            Mpint::from_bytes(&modulus).unwrap(),
        )
        .unwrap();
        PublicKey::from(KeyData::Rsa(public))
    }

    #[test]
    fn rsa_bits_are_the_true_length_of_the_modulus() {
        let profile = Profile::default();
        for (bits, accepted) in [
            (2048, true),
            (2047, false),
            (2041, false),
            (8192, true),
            (8193, false),
        ] {
            let mut found = Vec::new();
            let result = profile.check_key(&rsa_of_bits(bits), &mut found);
            assert_eq!(result.is_ok(), accepted, "{bits} bits");
        }
    }
}
