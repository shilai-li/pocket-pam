//! The daemon-phone channel (docs/protocol_v2.md §5.1-§5.2, ADR 0008):
//! `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`, prologue `"PocketPAM-wire-v2"`,
//! phone = initiator, daemon = responder, stream framing `len:u16` (big-endian).
//!
//! Built on `snow` 0.9.6 with one addition: every X25519 result is checked and
//! an all-zero one fails the handshake (§5.2 revision 19; `snow` does not
//! check). Checked against `tests/vectors/noise_v2.json` by
//! `tests/noise_v2_vectors.rs` (§15 T9).

use snow::params::{CipherChoice, DHChoice, HashChoice, NoiseParams};
use snow::resolvers::{CryptoResolver, DefaultResolver};
use snow::types::{Cipher, Dh, Hash, Random};
use snow::{Builder, HandshakeState, TransportState};
use zeroize::Zeroize;

pub const PROLOGUE: &[u8] = b"PocketPAM-wire-v2";
/// §5.1 caps on the Noise message (revision 18).
pub const MESSAGE1_MAX: usize = 256;
pub const MESSAGE2_MAX: usize = 128;
pub const TRANSPORT_MAX_MODE1: usize = 2048 + 16;
pub const TRANSPORT_MAX_MODE2: usize = 16384 + 16;

const PARAMS: &str = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
/// Message 1 is at least e (32) + encrypted s (32 + 16) + the payload tag (16).
const MESSAGE1_MIN: usize = 32 + 48 + 16;
/// Message 2 is at least e (32) + the payload tag (16).
const MESSAGE2_MIN: usize = 32 + 16;
const TAG: usize = 16;
const PSK_LOCATION: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    /// Over a §5.1 cap; rejected before any cryptography.
    TooLong,
    /// Shorter than the message can be.
    TooShort,
    /// An AEAD tag did not verify (wrong key, PSK, tampering, replay, order).
    Decrypt,
    /// An X25519 result was all zero (a small-order key); the handshake fails
    /// (§5.2, revision 19).
    Dh,
    /// The CSPRNG could not produce a key pair.
    KeyGeneration,
    NotImplemented,
}

fn from_snow(e: snow::Error) -> NoiseError {
    match e {
        snow::Error::Dh => NoiseError::Dh,
        // Decryption failures, and anything else snow refuses, fail closed as
        // an authentication failure.
        _ => NoiseError::Decrypt,
    }
}

/// X25519 from snow's default resolver, with the all-zero check.
struct CheckedDh(Box<dyn Dh>);

impl Dh for CheckedDh {
    fn name(&self) -> &'static str {
        self.0.name()
    }
    fn pub_len(&self) -> usize {
        self.0.pub_len()
    }
    fn priv_len(&self) -> usize {
        self.0.priv_len()
    }
    fn set(&mut self, privkey: &[u8]) {
        self.0.set(privkey)
    }
    fn generate(&mut self, rng: &mut dyn Random) {
        self.0.generate(rng)
    }
    fn pubkey(&self) -> &[u8] {
        self.0.pubkey()
    }
    fn privkey(&self) -> &[u8] {
        self.0.privkey()
    }
    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        self.0.dh(pubkey, out)?;
        let len = self.0.pub_len();
        if out[..len].iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return Err(snow::Error::Dh);
        }
        Ok(())
    }
}

struct Resolver;

impl CryptoResolver for Resolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }
    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        DefaultResolver.resolve_dh(choice).map(|dh| Box::new(CheckedDh(dh)) as Box<dyn Dh>)
    }
    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }
    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

fn builder<'a>() -> Builder<'a> {
    let params: NoiseParams = PARAMS.parse().expect("valid Noise parameters");
    Builder::with_resolver(params, Box::new(Resolver)).prologue(PROLOGUE)
}

/// A new X25519 static key pair from the system CSPRNG: `(private, public)`.
/// The daemon creates its host key with this at first start (§7.3 step 2).
pub fn generate_keypair() -> Result<([u8; 32], [u8; 32]), NoiseError> {
    let mut kp = builder().generate_keypair().map_err(|_| NoiseError::KeyGeneration)?;
    let private: [u8; 32] = kp.private.as_slice().try_into().map_err(|_| NoiseError::KeyGeneration)?;
    let public: [u8; 32] = kp.public.as_slice().try_into().map_err(|_| NoiseError::KeyGeneration)?;
    kp.private.zeroize();
    Ok((private, public))
}

/// The X25519 public key of `private` (checks a stored host key pair).
pub fn public_key(private: &[u8; 32]) -> Result<[u8; 32], NoiseError> {
    let mut dh = DefaultResolver.resolve_dh(&DHChoice::Curve25519).ok_or(NoiseError::KeyGeneration)?;
    dh.set(private);
    dh.pubkey().try_into().map_err(|_| NoiseError::KeyGeneration)
}

/// What `len` may be for the next frame on a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Message1,
    Message2,
    /// On a session of this `mode` (1 session, 2 enrollment).
    Transport { mode: u8 },
}

/// Checks a frame's `len` against its cap before the body is read (§5.1).
pub fn check_frame_len(kind: FrameKind, len: u16) -> Result<(), NoiseError> {
    let cap = match kind {
        FrameKind::Message1 => MESSAGE1_MAX,
        FrameKind::Message2 => MESSAGE2_MAX,
        FrameKind::Transport { mode: 1 } => TRANSPORT_MAX_MODE1,
        FrameKind::Transport { mode: 2 } => TRANSPORT_MAX_MODE2,
        FrameKind::Transport { .. } => return Err(NoiseError::TooLong),
    };
    if usize::from(len) > cap {
        return Err(NoiseError::TooLong);
    }
    Ok(())
}

/// `len:u16` (big-endian) followed by the message.
pub fn frame(message: &[u8]) -> Result<Vec<u8>, NoiseError> {
    let len = u16::try_from(message.len()).map_err(|_| NoiseError::TooLong)?;
    let mut out = Vec::with_capacity(2 + message.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(message);
    Ok(out)
}

/// Message 1 as the daemon reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message1 {
    /// The phone static key revealed by message 1 (§5.2 step 3 checks it).
    pub phone_static: [u8; 32],
    /// The `HELLO` payload, still to be parsed strictly (§6).
    pub payload: Vec<u8>,
}

/// The daemon's side of one handshake.
pub struct Responder {
    hs: HandshakeState,
}

impl Responder {
    pub fn new(host_static_private: &[u8; 32]) -> Result<Self, NoiseError> {
        let hs = builder().local_private_key(host_static_private).build_responder().map_err(from_snow)?;
        Ok(Responder { hs })
    }

    /// Tests only: a fixed ephemeral key, so handshakes match the vectors.
    #[doc(hidden)]
    pub fn with_ephemeral_for_tests(host_static_private: &[u8; 32], ephemeral_private: &[u8; 32]) -> Result<Self, NoiseError> {
        let hs = builder()
            .local_private_key(host_static_private)
            .fixed_ephemeral_key_for_testing_only(ephemeral_private)
            .build_responder()
            .map_err(from_snow)?;
        Ok(Responder { hs })
    }

    pub fn read_message1(&mut self, message: &[u8]) -> Result<Message1, NoiseError> {
        if message.len() > MESSAGE1_MAX {
            return Err(NoiseError::TooLong);
        }
        if message.len() < MESSAGE1_MIN {
            return Err(NoiseError::TooShort);
        }
        let mut buf = [0u8; MESSAGE1_MAX];
        let res = self.hs.read_message(message, &mut buf).map_err(from_snow);
        let n = match res {
            Ok(n) => n,
            Err(e) => {
                buf.zeroize();
                return Err(e);
            }
        };
        let payload = buf[..n].to_vec();
        buf.zeroize();
        let phone_static: [u8; 32] = self
            .hs
            .get_remote_static()
            .and_then(|s| s.try_into().ok())
            .ok_or(NoiseError::Decrypt)?;
        Ok(Message1 { phone_static, payload })
    }

    /// Sets the PSK chosen from message 1 (§5.2 step 4) and writes message 2.
    pub fn write_message2(mut self, psk: &[u8; 32], payload: &[u8]) -> Result<(Vec<u8>, Transport), NoiseError> {
        self.hs.set_psk(usize::from(PSK_LOCATION), psk).map_err(from_snow)?;
        let mut buf = vec![0u8; MESSAGE2_MAX.max(payload.len() + MESSAGE2_MIN)];
        let n = self.hs.write_message(payload, &mut buf).map_err(from_snow)?;
        buf.truncate(n);
        Ok((buf, Transport::from_handshake(self.hs)?))
    }
}

/// The phone's side of one handshake (the daemon uses it only in tests and
/// the synthetic phone).
pub struct Initiator {
    hs: HandshakeState,
}

impl Initiator {
    pub fn new(phone_static_private: &[u8; 32], host_static_public: &[u8; 32], psk: &[u8; 32]) -> Result<Self, NoiseError> {
        let hs = builder()
            .local_private_key(phone_static_private)
            .remote_public_key(host_static_public)
            .psk(PSK_LOCATION, psk)
            .build_initiator()
            .map_err(from_snow)?;
        Ok(Initiator { hs })
    }

    #[doc(hidden)]
    pub fn with_ephemeral_for_tests(
        phone_static_private: &[u8; 32],
        host_static_public: &[u8; 32],
        psk: &[u8; 32],
        ephemeral_private: &[u8; 32],
    ) -> Result<Self, NoiseError> {
        let hs = builder()
            .local_private_key(phone_static_private)
            .remote_public_key(host_static_public)
            .psk(PSK_LOCATION, psk)
            .fixed_ephemeral_key_for_testing_only(ephemeral_private)
            .build_initiator()
            .map_err(from_snow)?;
        Ok(Initiator { hs })
    }

    pub fn write_message1(&mut self, payload: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let mut buf = vec![0u8; payload.len() + MESSAGE1_MIN];
        let n = self.hs.write_message(payload, &mut buf).map_err(from_snow)?;
        buf.truncate(n);
        Ok(buf)
    }

    pub fn read_message2(mut self, message: &[u8]) -> Result<(Vec<u8>, Transport), NoiseError> {
        if message.len() > MESSAGE2_MAX {
            return Err(NoiseError::TooLong);
        }
        if message.len() < MESSAGE2_MIN {
            return Err(NoiseError::TooShort);
        }
        let mut buf = [0u8; MESSAGE2_MAX];
        let res = self.hs.read_message(message, &mut buf).map_err(from_snow);
        let n = match res {
            Ok(n) => n,
            Err(e) => {
                buf.zeroize();
                return Err(e);
            }
        };
        let payload = buf[..n].to_vec();
        buf.zeroize();
        Ok((payload, Transport::from_handshake(self.hs)?))
    }
}

/// An established session's transport state (either side): the pair of Noise
/// CipherStates. A failed decryption leaves the nonce unchanged (Noise §5.1);
/// the session layer, not this type, closes the session on any failure (§5.3).
pub struct Transport {
    state: TransportState,
    binding: [u8; 32],
}

impl Transport {
    fn from_handshake(hs: HandshakeState) -> Result<Self, NoiseError> {
        if !hs.is_handshake_finished() {
            return Err(NoiseError::Decrypt);
        }
        let binding: [u8; 32] = hs.get_handshake_hash().try_into().map_err(|_| NoiseError::Decrypt)?;
        let state = hs.into_transport_mode().map_err(from_snow)?;
        Ok(Transport { state, binding })
    }

    /// The handshake hash after message 2 (§5.2 `channel_binding`).
    pub fn channel_binding(&self) -> Result<[u8; 32], NoiseError> {
        Ok(self.binding)
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if plaintext.len() + TAG > TRANSPORT_MAX_MODE2 {
            return Err(NoiseError::TooLong);
        }
        let mut buf = vec![0u8; plaintext.len() + TAG];
        let n = self.state.write_message(plaintext, &mut buf).map_err(from_snow)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Any failure closes the session (§5.3); the nonce does not advance.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, NoiseError> {
        if ciphertext.len() > TRANSPORT_MAX_MODE2 {
            return Err(NoiseError::TooLong);
        }
        if ciphertext.len() < TAG {
            return Err(NoiseError::Decrypt);
        }
        let mut buf = vec![0u8; ciphertext.len()];
        let n = self.state.read_message(ciphertext, &mut buf).map_err(from_snow)?;
        buf.truncate(n);
        Ok(buf)
    }
}
