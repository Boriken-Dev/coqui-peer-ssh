#![doc = include_str!("../README.md")]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(missing_debug_implementations)]
#![warn(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;

mod algorithm;
mod error;
mod handshake;
mod identity;
mod trust;
mod wire;

pub use algorithm::{Algorithm, OnOutside, Outside, Profile};
pub use coqui_peer::{
    Established, KeyMaterial, MessageTransport, Method, PeerId, Random, TrustStore, pair,
};
pub use error::Error;
pub use handshake::{METHOD, Plaintext, Ssh, SshBuilder, SshHandshake, random};
pub use identity::{Identity, MAX_KEY_FILE};
pub use ssh_key;
pub use trust::{Admit, Trust};
pub use wire::{MAX_HANDSHAKE_MESSAGE, NONCE_LEN, TRANSCRIPT_LABEL};
