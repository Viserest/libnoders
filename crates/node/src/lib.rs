pub type Id = u32;

enum EncryptError {}
enum HandlerError {}

struct Config<I = (), P = (), E = (), H = ()> {
    encrypt: E,
    handler: H,
    _types: std::marker::PhantomData<(I, P)>,
}

impl Config<(), (), (), ()> {
    fn new() -> Self {
        Self {
            encrypt: (),
            handler: (),
            _types: std::marker::PhantomData,
        }
    }
}

impl<I, P, E, H> Config<I, P, E, H> {
    pub fn identity<NewI>(self) -> Config<NewI, P, E, H> {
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

    pub fn packet(&self, from: I, to: I, payload: P) -> Packet<I, P>
    where
        I: Into<Vec<u8>>,
        P: Into<Vec<u8>>,
    {
        Packet {
            from,
            to,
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
    use super::*;

    #[derive(Debug, PartialEq)]
    struct Identity(u32);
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
            .encrypt(|from, to, payload| {
                // Encrypt payload and return the bytes
                Ok(Vec::new())
            })
            .handler(|from, to, bytes| {
                // Send here using bytes
                Ok(())
            });
        let packet = config.packet(Identity(0), Identity(1), Payload([1u8; 256]));
        assert_eq!(packet.from, Identity(0));
        assert_eq!(packet.to, Identity(1));
        assert_eq!(packet.payload, Payload([1u8; 256]));
        assert_eq!(packet.checksum, [0u8; 32]);
    }
}
