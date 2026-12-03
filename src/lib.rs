//!
//! Peer to peer packet protocol.
//!
//! Nodes know themselves and the peers they are connected to.
//!
//! Flow of a send and receive:
//! ```text
//! Payload -> Packet<Payload> -> Encrypt() -> Send() -> On Wire -> Receive() -> Decrypt() -> Packet<Payload> -> Payload.
//! ```
//!

pub mod crypto;
mod node;
mod packet;
pub mod signal;
pub mod tcp;
pub mod tls;
pub mod wire;

use std::{fmt, hash::Hash};

pub use node::Node;
pub use packet::{Kind, PACKET_VERSION, Packet};

/// An identity is how peers are named and found.
/// The developer provides the type; the library only needs it to be turned into bytes and back
/// so it can be written into the packet header.
pub trait Address: Clone + Eq + Hash + Send + Sync + 'static {
    /// Binary form of the identity (stored in packet headers).
    fn to_bytes(&self) -> Vec<u8>;
    /// Rebuild an identity from its binary form. None if the bytes are not an identity.
    fn from_bytes(bytes: &[u8]) -> Option<Self>;
}

/// Convert payload into bytes while also encrypting them.
pub type EncryptionFn<I, P> = Box<dyn Fn(&I, &I, P) -> Result<Vec<u8>, NodeError> + Send + Sync>;
/// Convert bytes into payload while also decrypting them. Arguments are (from, to, bytes).
pub type DecryptionFn<I, P> = Box<dyn Fn(&I, &I, Vec<u8>) -> Result<P, NodeError> + Send + Sync>;

/// Send bytes (one whole packet) towards `to`. Arguments are (from, to, bytes).
pub type SendFn<I> = Box<dyn Fn(&I, &I, Vec<u8>) -> Result<(), NodeError> + Send + Sync>;
/// Receive the bytes of one whole packet.
/// Should block for a short while at most and return `NodeError::Timeout` when nothing arrived,
/// so that the node is able to stop.
pub type ReceiveFn = Box<dyn Fn() -> Result<Vec<u8>, NodeError> + Send + Sync>;

/// Answer to a request. Return None to not answer.
pub type RequestFn<I, P> = Box<dyn Fn(&I, P) -> Option<P> + Send + Sync>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeError {
    /// Encryption and decryption
    EncryptionTls,
    EncryptionSignal,
    Encryption,
    DecryptionTls,
    DecryptionSignal,
    Decryption,
    /// Handler
    SendTcp,
    Send,
    ReceiveTcp,
    Receive,
    /// Receive found nothing yet. Not a failure.
    Timeout,
    /// Packet bytes were cut short or invalid.
    Malformed,
    /// CRC-32 of packet did not match.
    Checksum,
    /// Packet has a version this library does not know.
    Version(u8),
    /// Random numbers or key math failed.
    Crypto,
    /// No encryption session exists with this peer (signal), or keys are missing.
    NoSession,
    /// A required part was not set up. Names the missing part.
    NotConfigured(&'static str),
    NotRunning,
    AlreadyRunning,
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NodeError {}
