//!
//! Nodes know itself and the peers its connected to.
//!

mod node;
mod packet;
mod signal;
mod tls;

pub use node::Node;
pub use packet::Packet;

/// Convert payload into bytes while also encrypting them.
type EncryptionFn<I, P> = Box<dyn Fn(&I, &I, P) -> Result<Vec<u8>, NodeError>>;
/// Convert bytes into payload while also decrypting them.
type DecryptionFn<I, P> = Box<dyn Fn(I, I, Vec<u8>) -> Result<P, NodeError>>;

/// Send bytes to to's identity.
type SendFn<I> = Box<dyn Fn(&I, &I, Vec<u8>) -> Result<(), NodeError>>;
/// Receive bytes from node's advertise identity.
type ReceiveFn<I> = Box<dyn Fn() -> Result<(I, I, Vec<u8>), NodeError>>;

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
}
