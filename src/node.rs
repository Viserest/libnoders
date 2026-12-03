use std::{net::IpAddr, sync::Mutex, thread::JoinHandle, time::Duration};

use crate::{DecryptionFn, EncryptionFn, NodeError, Packet, ReceiveFn, SendFn, signal, tls};

pub struct Node<I, P>
where
    I: Into<Vec<u8>>,
{
    // Peers
    myself: I,
    join: Vec<I>,
    peers: Vec<I>,
    // Functions
    encrypt_fn: Option<EncryptionFn<I, P>>,
    decrypt_fn: Option<DecryptionFn<I, P>>,
    send_fn: Option<SendFn<I>>,
    receive_fn: Option<ReceiveFn<I>>,
    // Config
    max_peers: u64,
    gossip_interval: Duration,
    peer_timeout: Duration,
    // If tokio feature is not enabled. If tokio feature is enabled use tokio runtime and tasks.
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl<I, P> Node<I, P>
where
    I: Into<Vec<u8>>,
{
    /// Create a new node config.
    /// You must install encryption/decryption functions and send/receive functions.
    /// Premade ones are available:
    /// - encryption_tls()
    /// - encryption_signal()
    /// - handler_tcp()
    pub fn new(id: I, join: Vec<I>) -> Self {
        Self {
            myself: id,
            join,
            peers: Vec::new(),
            encrypt_fn: None,
            decrypt_fn: None,
            send_fn: None,
            receive_fn: None,
            max_peers: 128,
            gossip_interval: Duration::from_secs(5),
            peer_timeout: Duration::from_secs(30),
            threads: Mutex::new(Vec::new()),
        }
    }

    /// Add encryption and decryption functions.
    /// Allows encrypting and decrypting using any algorithm.
    pub fn encryption(
        mut self,
        encrypt_fn: EncryptionFn<I, P>,
        decrypt_fn: DecryptionFn<I, P>,
    ) -> Self {
        self.encrypt_fn = Some(encrypt_fn);
        self.decrypt_fn = Some(decrypt_fn);
        self
    }
    /// Add tls encryption and decryption functions.
    /// Identity must store tls keys.
    /// Payload must be converted to and from bytes.
    pub fn encryption_tls(mut self) -> Self
    where
        I: tls::KeysTrait,
        P: Into<Vec<u8>> + From<Vec<u8>>,
    {
        self
    }
    /// Add signal encryption and decryption functions.
    /// Identity must store signal keys.
    /// Payload must be converted to and from bytes.
    pub fn encryption_signal(mut self) -> Self
    where
        I: signal::KeysTrait,
        P: Into<Vec<u8>> + From<Vec<u8>>,
    {
        self
    }

    /// Add send and receive functions.
    /// Allows sending over any protocol or physical medium.
    pub fn handler(mut self, send_fn: SendFn<I>, receive_fn: ReceiveFn<I>) -> Self {
        self.send_fn = Some(send_fn);
        self.receive_fn = Some(receive_fn);
        self
    }
    /// Add tcp send and receive functions.
    /// Sending over tcp requires ip address and port.
    pub fn handler_tcp(mut self) -> Self
    where
        I: Into<(IpAddr, u16)>,
    {
        self
    }

    /// Send a packet and collect its response.
    /// Packet -> Encrypted -> Send -> Receive -> Decrypted -> Packet.
    pub fn call(&self, to: &I, payload: P) -> Result<P, NodeError> {
        // Request Packet
        let req_packet = Packet::new(&self.myself, to, payload);
        // Request Packet as bytes, now encrypted.
        let out_bytes = req_packet.encryption(self.encrypt_fn);
        // Send bytes.
        let req = self.send_fn(&self.myself, to, out_bytes);
        // Receive bytes.
        let mut in_bytes;
        let res = self.receive_fn(&self.myself, to, &mut in_bytes);
        // Response Packet as bytes, maybe encrypted.
        Packet::decryption(self.decrypt_fn, in_bytes)
    }
}
