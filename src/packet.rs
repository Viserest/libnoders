//!
//! Packets wrap a payload for transmission.
//!
//! Wire format (binary, big endian):
//! ```text
//! magic "LN" | version u8 | kind u8 | hops u8 | id u64
//! | from_len u16 | from | to_len u16 | to
//! | body_len u32 | body (the encrypted payload)
//! | crc32 u32 (over every byte before it)
//! ```
//! The header (from, to, hops) is readable by every node a packet travels through,
//! so hops can forward it. The payload is only readable by the destination.
//!

use crate::{
    Address, DecryptionFn, EncryptionFn, NodeError,
    crypto::crc32,
    wire::{Reader, Writer},
};

/// Version of the packet layout. Payload versions are handled by the payload type.
pub const PACKET_VERSION: u8 = 1;
/// How many nodes a packet may be forwarded through by default.
pub const HOPS_DEFAULT: u8 = 4;
const MAGIC: [u8; 2] = *b"LN";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Wants a response with the same id.
    Request,
    /// Answer to a request.
    Response,
    /// Nobody answers.
    Oneway,
}

impl Kind {
    fn to_u8(self) -> u8 {
        match self {
            Kind::Request => 0,
            Kind::Response => 1,
            Kind::Oneway => 2,
        }
    }
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Kind::Request),
            1 => Some(Kind::Response),
            2 => Some(Kind::Oneway),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Packet<I, P> {
    pub kind: Kind,
    pub id: u64,
    /// Remaining forwards.
    pub hops: u8,
    pub from: I,
    pub to: I,
    pub payload: P,
}

impl<I, P> Packet<I, P> {
    /// Create a packet that nobody answers.
    pub fn new(from: I, to: I, payload: P) -> Self {
        Packet {
            kind: Kind::Oneway,
            id: 0,
            hops: HOPS_DEFAULT,
            from,
            to,
            payload,
        }
    }

    /// Set what kind of packet this is and which exchange it belongs to.
    pub fn with_kind(mut self, kind: Kind, id: u64) -> Self {
        self.kind = kind;
        self.id = id;
        self
    }
}

impl<I: Address, P> Packet<I, P> {
    /// Encrypt the payload and write the packet as bytes.
    pub fn encode(self, encrypt_fn: &EncryptionFn<I, P>) -> Result<Vec<u8>, NodeError> {
        let body = encrypt_fn(&self.from, &self.to, self.payload)?;
        frame(self.kind, self.id, self.hops, &self.from, &self.to, &body)
    }
}

impl<I: Address> Packet<I, Vec<u8>> {
    /// Read packet bytes. The payload stays as encrypted bytes until `decrypt`.
    pub fn decode(bytes: &[u8]) -> Result<Self, NodeError> {
        if bytes.len() < 4 {
            return Err(NodeError::Malformed);
        }
        let (data, crc) = bytes.split_at(bytes.len() - 4);
        if crc32(data).to_be_bytes() != crc {
            return Err(NodeError::Checksum);
        }
        let mut r = Reader::new(data);
        if r.take(2).ok_or(NodeError::Malformed)? != MAGIC {
            return Err(NodeError::Malformed);
        }
        let version = r.u8().ok_or(NodeError::Malformed)?;
        if version != PACKET_VERSION {
            return Err(NodeError::Version(version));
        }
        let kind = r.u8().and_then(Kind::from_u8).ok_or(NodeError::Malformed)?;
        let hops = r.u8().ok_or(NodeError::Malformed)?;
        let id = r.u64().ok_or(NodeError::Malformed)?;
        let from_len = r.u16().ok_or(NodeError::Malformed)? as usize;
        let from = r
            .take(from_len)
            .and_then(I::from_bytes)
            .ok_or(NodeError::Malformed)?;
        let to_len = r.u16().ok_or(NodeError::Malformed)? as usize;
        let to = r
            .take(to_len)
            .and_then(I::from_bytes)
            .ok_or(NodeError::Malformed)?;
        let body = r.bytes().ok_or(NodeError::Malformed)?.to_vec();
        if r.remaining() != 0 {
            return Err(NodeError::Malformed);
        }
        Ok(Packet {
            kind,
            id,
            hops,
            from,
            to,
            payload: body,
        })
    }

    /// Write the packet again without touching the payload. Used for forwarding.
    pub fn to_bytes(&self) -> Result<Vec<u8>, NodeError> {
        frame(
            self.kind,
            self.id,
            self.hops,
            &self.from,
            &self.to,
            &self.payload,
        )
    }

    /// Decrypt the payload.
    pub fn decrypt<P>(self, decrypt_fn: &DecryptionFn<I, P>) -> Result<Packet<I, P>, NodeError> {
        let payload = decrypt_fn(&self.from, &self.to, self.payload)?;
        Ok(Packet {
            kind: self.kind,
            id: self.id,
            hops: self.hops,
            from: self.from,
            to: self.to,
            payload,
        })
    }
}

fn frame<I: Address>(
    kind: Kind,
    id: u64,
    hops: u8,
    from: &I,
    to: &I,
    body: &[u8],
) -> Result<Vec<u8>, NodeError> {
    let from = from.to_bytes();
    let to = to.to_bytes();
    if from.len() > u16::MAX as usize || to.len() > u16::MAX as usize {
        return Err(NodeError::Malformed);
    }
    let mut w = Writer::new();
    w.raw(&MAGIC)
        .u8(PACKET_VERSION)
        .u8(kind.to_u8())
        .u8(hops)
        .u64(id);
    w.u16(from.len() as u16).raw(&from);
    w.u16(to.len() as u16).raw(&to);
    w.bytes(body);
    let crc = crc32(w.as_slice());
    w.u32(crc);
    Ok(w.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, PartialEq, Eq, Hash, Debug)]
    struct Id(u32);
    impl Address for Id {
        fn to_bytes(&self) -> Vec<u8> {
            self.0.to_be_bytes().to_vec()
        }
        fn from_bytes(b: &[u8]) -> Option<Self> {
            Some(Id(u32::from_be_bytes(b.try_into().ok()?)))
        }
    }

    fn passthrough() -> (EncryptionFn<Id, Vec<u8>>, DecryptionFn<Id, Vec<u8>>) {
        (Box::new(|_, _, p| Ok(p)), Box::new(|_, _, b| Ok(b)))
    }

    #[test]
    fn roundtrip() {
        let (enc, dec) = passthrough();
        let bytes = Packet::new(Id(1), Id(2), b"hi".to_vec())
            .with_kind(Kind::Request, 77)
            .encode(&enc)
            .unwrap();
        let p = Packet::<Id, Vec<u8>>::decode(&bytes)
            .unwrap()
            .decrypt(&dec)
            .unwrap();
        assert_eq!(
            (p.from, p.to, p.id, p.kind, p.hops),
            (Id(1), Id(2), 77, Kind::Request, HOPS_DEFAULT)
        );
        assert_eq!(p.payload, b"hi");
    }

    #[test]
    fn forwarding_keeps_payload() {
        let (enc, _) = passthrough();
        let bytes = Packet::new(Id(1), Id(2), b"x".to_vec())
            .encode(&enc)
            .unwrap();
        let mut p = Packet::<Id, Vec<u8>>::decode(&bytes).unwrap();
        p.hops -= 1;
        let again = Packet::<Id, Vec<u8>>::decode(&p.to_bytes().unwrap()).unwrap();
        assert_eq!(again.hops, HOPS_DEFAULT - 1);
        assert_eq!(again.payload, b"x");
    }

    #[test]
    fn corruption_and_version() {
        let (enc, _) = passthrough();
        let bytes = Packet::new(Id(1), Id(2), b"x".to_vec())
            .encode(&enc)
            .unwrap();
        let mut bad = bytes.clone();
        bad[10] ^= 0xFF;
        assert_eq!(
            Packet::<Id, Vec<u8>>::decode(&bad).unwrap_err(),
            NodeError::Checksum
        );
        // A packet from a future version with a valid checksum.
        let mut future = bytes[..bytes.len() - 4].to_vec();
        future[2] = 9;
        future.extend_from_slice(&crc32(&future).to_be_bytes());
        assert_eq!(
            Packet::<Id, Vec<u8>>::decode(&future).unwrap_err(),
            NodeError::Version(9)
        );
        assert_eq!(
            Packet::<Id, Vec<u8>>::decode(&[1, 2]).unwrap_err(),
            NodeError::Malformed
        );
    }
}
