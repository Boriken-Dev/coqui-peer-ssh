//! The messages' byte layout: `PROTOCOL.md` describes it.

use alloc::vec::Vec;

use crate::error::Error;

/// The first byte of every message.
pub(crate) const VERSION: u8 = 1;
/// The initiator's nonce and key.
pub(crate) const OFFER: u8 = 1;
/// The responder's nonce, key and signature.
pub(crate) const ANSWER: u8 = 2;
/// The initiator's signature.
pub(crate) const CONFIRM: u8 = 3;

/// The signature of the initiator covers the transcript with this role byte.
pub(crate) const ROLE_INITIATOR: u8 = 1;
/// The signature of the responder covers the transcript with this role byte.
pub(crate) const ROLE_RESPONDER: u8 = 2;

/// The length of each side's nonce.
pub const NONCE_LEN: usize = 32;

/// The text that opens every signed transcript, so a signature made for another purpose or
/// another version of this wire never verifies.
pub const TRANSCRIPT_LABEL: &[u8] = b"coqui-peer-ssh v1";

/// The longest message this crate reads: a 16 KiB RSA key is under 2.1 KiB, so this bounds
/// nothing a profile accepts, and a stranger's declared field lengths cost nothing before it.
pub const MAX_HANDSHAKE_MESSAGE: usize = 16 * 1024;

/// A length that fits the four bytes a `string` has for it.
pub(crate) fn checked_len(length: usize) -> Result<u32, Error> {
    u32::try_from(length).map_err(|_| Error::TooLong)
}

/// A four-byte big-endian length, then the bytes. The caller has checked the length.
pub(crate) fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The bytes both sides sign, differing by `role`.
pub(crate) fn transcript(
    role: u8,
    nonce_initiator: &[u8; NONCE_LEN],
    nonce_responder: &[u8; NONCE_LEN],
    key_initiator: &[u8],
    key_responder: &[u8],
    purpose: &[u8],
    binding: &[u8],
) -> Result<Vec<u8>, Error> {
    checked_len(purpose.len())?;
    checked_len(binding.len())?;
    let mut out = Vec::with_capacity(
        TRANSCRIPT_LABEL.len()
            + 1
            + 2 * NONCE_LEN
            + 12
            + key_initiator.len()
            + key_responder.len()
            + binding.len(),
    );
    out.extend_from_slice(TRANSCRIPT_LABEL);
    out.push(role);
    out.extend_from_slice(nonce_initiator);
    out.extend_from_slice(nonce_responder);
    field(&mut out, key_initiator);
    field(&mut out, key_responder);
    field(&mut out, purpose);
    field(&mut out, binding);
    Ok(out)
}

/// A message read front to back; every read is bounded by what is left.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    /// Starts reading `message`, which must open with this version and `tag`.
    pub(crate) fn open(message: &'a [u8], tag: u8) -> Result<Self, Error> {
        if message.len() > MAX_HANDSHAKE_MESSAGE {
            return Err(Error::Malformed);
        }
        match message {
            [VERSION, found, rest @ ..] if *found == tag => Ok(Self(rest)),
            _ => Err(Error::Malformed),
        }
    }

    pub(crate) fn nonce(&mut self) -> Result<[u8; NONCE_LEN], Error> {
        let (nonce, rest) = self.0.split_first_chunk().ok_or(Error::Malformed)?;
        self.0 = rest;
        Ok(*nonce)
    }

    pub(crate) fn string(&mut self) -> Result<&'a [u8], Error> {
        let (length, rest) = self.0.split_first_chunk::<4>().ok_or(Error::Malformed)?;
        let length = usize::try_from(u32::from_be_bytes(*length)).map_err(|_| Error::Malformed)?;
        if rest.len() < length {
            return Err(Error::Malformed);
        }
        let (bytes, rest) = rest.split_at(length);
        self.0 = rest;
        Ok(bytes)
    }

    /// Ends the message: nothing may follow what was read.
    pub(crate) fn end(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Malformed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::checked_len;
    use crate::error::Error;

    #[test]
    fn a_length_over_four_gibibytes_is_refused() {
        assert_eq!(checked_len(0).unwrap(), 0);
        assert_eq!(checked_len(u32::MAX as usize).unwrap(), u32::MAX);
        if let Some(over) = (u32::MAX as usize).checked_add(1) {
            assert!(matches!(checked_len(over), Err(Error::TooLong)));
        }
    }
}
