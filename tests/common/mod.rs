//! What the test files share: key makers, an in-memory transport and a stepping driver.
#![allow(dead_code)]

use std::convert::Infallible;
use std::io;
use std::sync::mpsc::{Receiver, Sender, channel};

use coqui_peer::{Established, Handshake, MessageTransport, Method};
use coqui_peer_ssh::ssh_key::private::{Ed25519Keypair, KeypairData, RsaKeypair};
use coqui_peer_ssh::ssh_key::{Algorithm, EcdsaCurve, PrivateKey};
use coqui_peer_ssh::{Error, Identity, Plaintext, Ssh, SshHandshake, Trust};

/// The operating system's generator as the `rand_core` that `ssh-key` takes.
pub struct SysRng;

impl rand_core::TryRng for SysRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        getrandom::fill(out).expect("the operating system's generator works");
        Ok(())
    }
}

impl rand_core::TryCryptoRng for SysRng {}

/// The key types the method signs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ed25519,
    EcdsaNistP256,
    Rsa2048,
}

pub const KINDS: [Kind; 3] = [Kind::Ed25519, Kind::EcdsaNistP256, Kind::Rsa2048];

pub fn private_key(kind: Kind) -> PrivateKey {
    let mut rng = SysRng;
    match kind {
        Kind::Ed25519 => {
            PrivateKey::new(KeypairData::from(Ed25519Keypair::random(&mut rng)), "test").unwrap()
        }
        Kind::EcdsaNistP256 => PrivateKey::random(
            &mut rng,
            Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            },
        )
        .unwrap(),
        Kind::Rsa2048 => PrivateKey::new(
            KeypairData::from(RsaKeypair::random(&mut rng, 2048).unwrap()),
            "test",
        )
        .unwrap(),
    }
}

pub fn identity(kind: Kind) -> Identity {
    Identity::from_private_key(private_key(kind)).unwrap()
}

/// A client that admits `server`, and a server that admits `client`.
pub fn pinned_pair(client: &Identity, server: &Identity) -> (Ssh, Ssh) {
    (
        Ssh::builder(client.clone())
            .responders(Trust::pinned([server.peer_id()]))
            .build(),
        Ssh::builder(server.clone())
            .initiators(Trust::pinned([client.peer_id()]))
            .build(),
    )
}

pub struct Pipe(pub Sender<Vec<u8>>, pub Receiver<Vec<u8>>);

impl MessageTransport for Pipe {
    fn send(&mut self, message: &[u8]) -> io::Result<()> {
        self.0
            .send(message.to_vec())
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    fn recv(&mut self) -> io::Result<Vec<u8>> {
        self.1
            .recv()
            .map_err(|_| io::ErrorKind::UnexpectedEof.into())
    }
}

/// Two ends of an in-memory message transport.
pub fn pipes() -> (Pipe, Pipe) {
    let ((to_server, at_server), (to_client, at_client)) = (channel(), channel());
    (Pipe(to_server, at_client), Pipe(to_client, at_server))
}

/// What each side of a run ended in.
#[derive(Debug)]
pub struct Run {
    pub dialer: Result<Established<Plaintext>, Error>,
    pub listener: Result<Established<Plaintext>, Error>,
}

/// Runs both sides in memory, message by message. A side that stopped because the other one
/// failed reports [`Error::State`].
pub fn run(client: &Ssh, server: &Ssh) -> Run {
    let (dialing, listening) = match (client.initiate(), server.respond(None)) {
        (Ok(dialing), Ok(listening)) => (dialing, listening),
        (Err(error), _) => {
            return Run {
                dialer: Err(error),
                listener: Err(Error::State),
            };
        }
        (_, Err(error)) => {
            return Run {
                dialer: Err(Error::State),
                listener: Err(error),
            };
        }
    };
    run_handshakes(dialing, listening, |_, message| message)
}

/// Like [`run`] with a hook that may change each message in flight: its arguments are the index of
/// the message (0 to 2) and the message.
pub fn run_handshakes(
    mut dialing: SshHandshake,
    mut listening: SshHandshake,
    mut tamper: impl FnMut(usize, Vec<u8>) -> Vec<u8>,
) -> Run {
    let mut index = 0;
    let mut dialer_error = None;
    let mut listener_error = None;
    'exchange: loop {
        let mut moved = false;
        while let Some(message) = dialing.transmit().ok().flatten() {
            moved = true;
            let message = tamper(index, message);
            index += 1;
            if let Err(error) = listening.receive(&message) {
                listener_error = Some(error);
                break 'exchange;
            }
        }
        while let Some(message) = listening.transmit().ok().flatten() {
            moved = true;
            let message = tamper(index, message);
            index += 1;
            if let Err(error) = dialing.receive(&message) {
                dialer_error = Some(error);
                break 'exchange;
            }
        }
        if !moved || (dialing.is_complete() && listening.is_complete()) {
            break;
        }
    }
    Run {
        dialer: dialer_error.map_or_else(|| dialing.finish(), Err),
        listener: listener_error.map_or_else(|| listening.finish(), Err),
    }
}
