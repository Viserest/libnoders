use crate::{EncryptionFn, NodeError};

const HOPS_DEFAULT: u32 = 4;

pub struct Packet<I, P>
where
    I: Into<Vec<u8>>,
{
    from: I,
    to: I,
    hops: u32,
    checksum: [u8; 32],
    payload: P,
}

impl<I, P> Packet<I, P>
where
    I: Into<Vec<u8>>,
{
    /// Create a packet.
    pub fn new(from: I, to: I, payload: P) -> Self {
        Packet {
            from: from,
            to: to,
            hops: HOPS_DEFAULT,
            checksum: [0u8; 32],
            payload,
        }
    }

    fn push_u32(a: &mut Vec<u8>, b: u32) {
        a.push((b & 0xff) as u8);
        a.push(((b >> 8) & 0xff) as u8);
        a.push(((b >> 16) & 0xff) as u8);
        a.push(((b >> 24) & 0xff) as u8);
    }

    pub fn encryption(self, encrypt_fn: EncryptionFn<I, P>) -> Result<Vec<u8>, NodeError> {
        if let Ok(b) = encrypt_fn(&self.from, &self.to, self.payload) {
            let mut a: Vec<u8> = Vec::new();
            // Push from id
            a.extend::<Vec<u8>>(self.from.into());
            // Push to id
            a.extend::<Vec<u8>>(self.to.into());
            // Push hops
            Self::push_u32(&mut a, self.hops);
            // Push payload length
            Self::push_u32(&mut a, b.len() as u32);
            // Push payload
            a.extend::<Vec<u8>>(b);
            // Push checksum
            a.extend_from_slice(&self.checksum);
            return Ok(a);
        }
        Err(NodeError::Encryption)
    }
}
