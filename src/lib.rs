type Id = u32;

pub struct Packet<P>
where
    P: Into<Vec<u8>>,
{
    from: Id,
    to: Id,
    payload: P,
    checksum: [u8; 32],
}

impl<P> Packet<P>
where
    P: Into<Vec<u8>>,
{
    pub fn new(from: Id, to: Id, payload: P) -> Self {
        let checksum = [0u8; 32];
        Self {
            from,
            to,
            payload,
            checksum,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_works() {
        let packet = Packet::new(0, 1, [1u8; 256]);
        assert_eq!(packet.from, 0);
        assert_eq!(packet.to, 1);
        assert_eq!(packet.payload, [1u8; 256]);
        assert_eq!(packet.checksum, [0u8; 32]);
    }
}
