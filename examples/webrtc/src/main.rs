//!
//! Websocket- and WebRTC-like communication.
//!

use std::net::IpAddr;

use node::{Config, HandlerError, InternetTrait};

struct Identity(IpAddr, u16);
impl InternetTrait for Identity {
    fn a(&self) -> Result<(IpAddr, u16), HandlerError> {
        Ok((self.0, self.1))
    }
}
impl Clone for Identity {
    fn clone(&self) -> Self {
        Self(self.0.clone(), self.1)
    }
}

enum Payload {}

fn main() {
    let config = Config::new()
        .identity::<Identity>()
        .payload::<Payload>()
        .encrypt(|_from, _to, _packet| {
            let b: Vec<u8> = Vec::new();
            Ok(b)
        });
}
