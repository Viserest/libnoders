//!
//! Server cluster mesh network communication.
//! May need encryption if packets travel over external networks.
//!

use std::net::IpAddr;

use node::{Config, HandlerError, InternetTrait};

struct Identity(u32, IpAddr, u16);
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

enum Payload {
    Hello,
    Ping,
    Status,
    NewWork,
}

fn main() {
    let config = Config::new()
        .identity::<Identity>()
        .payload::<Payload>()
        .encrypt(|_from, _to, _packet| {
            let b: Vec<u8> = Vec::new();
            Ok(b)
        });
}
