use std::net::IpAddr;

pub enum EncryptError {}
pub enum HandlerError {
    UnknownInternetAddress,
    DoubleJump,
}

pub trait InternetTrait {
    fn a(&self) -> Result<(IpAddr, u16), HandlerError>;
}

pub struct Config<I = (), P = (), E = (), H = ()> {
    encrypt: E,
    handler: H,
    _types: std::marker::PhantomData<(I, P)>,
}

impl Config<(), (), (), ()> {
    pub fn new() -> Self {
        Self {
            encrypt: (),
            handler: (),
            _types: std::marker::PhantomData,
        }
    }
}

impl<I, P, E, H> Config<I, P, E, H> {
    pub fn identity<NewI>(self) -> Config<NewI, P, E, H>
    where
        NewI: InternetTrait,
    {
        Config {
            encrypt: self.encrypt,
            handler: self.handler,
            _types: std::marker::PhantomData,
        }
    }

    pub fn payload<NewP>(self) -> Config<I, NewP, E, H> {
        Config {
            encrypt: self.encrypt,
            handler: self.handler,
            _types: std::marker::PhantomData,
        }
    }

    pub fn encrypt<F>(self, func: F) -> Config<I, P, F, H>
    where
        F: Fn(I, I, P) -> Result<Vec<u8>, EncryptError>,
    {
        Config {
            encrypt: func,
            handler: self.handler,
            _types: std::marker::PhantomData,
        }
    }

    pub fn handler<F>(self, func: F) -> Config<I, P, E, F>
    where
        F: Fn(I, I, Vec<u8>) -> Result<(), HandlerError>,
    {
        Config {
            encrypt: self.encrypt,
            handler: func,
            _types: std::marker::PhantomData,
        }
    }

    pub fn packet(&self, from: &I, to: &I, payload: P) -> Packet<I, P>
    where
        I: Into<Vec<u8>> + Clone,
        P: Into<Vec<u8>>,
    {
        Packet {
            from: from.clone(),
            to: to.clone(),
            payload,
            checksum: [0u8; 32],
        }
    }
}

pub struct Packet<I, P>
where
    I: Into<Vec<u8>>,
    P: Into<Vec<u8>>,
{
    from: I,
    to: I,
    payload: P,
    checksum: [u8; 32],
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::InternetTrait;

    use super::*;

    #[derive(Debug, PartialEq)]
    struct Identity(u32, IpAddr, u16);
    impl Into<Vec<u8>> for Identity {
        fn into(self) -> Vec<u8> {
            let v = self.0;
            vec![
                ((v >> 24) & 0xFF) as u8,
                ((v >> 16) & 0xFF) as u8,
                ((v >> 8) & 0xFF) as u8,
                (v & 0xFF) as u8,
            ]
        }
    }
    impl InternetTrait for Identity {
        fn a(&self) -> Result<(IpAddr, u16), HandlerError> {
            Ok((self.1, self.2))
        }
    }
    impl Clone for Identity {
        fn clone(&self) -> Self {
            Self(self.0, self.1.clone(), self.2)
        }
    }
    #[derive(Debug, PartialEq)]
    struct Payload([u8; 256]);
    impl Into<Vec<u8>> for Payload {
        fn into(self) -> Vec<u8> {
            self.0.to_vec()
        }
    }

    #[test]
    fn it_works() {
        let config = Config::new()
            .identity::<Identity>()
            .payload::<Payload>()
            .encrypt(|_from, _to, _payload| {
                // Encrypt payload and return the bytes
                Ok(Vec::new())
            })
            .handler(|_from, _to, _bytes| {
                // Send here using bytes
                Ok(())
            });
        let id1 = Identity(0, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 35000);
        let id2 = Identity(1, IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 35001);
        let packet = config.packet(&id1, &id2, Payload([1u8; 256]));
        assert_eq!(packet.from, id1);
        assert_eq!(packet.to, id2);
        assert_eq!(packet.payload, Payload([1u8; 256]));
        assert_eq!(packet.checksum, [0u8; 32]);
    }
}
