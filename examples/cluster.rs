//!
//! Server cluster mesh network communication.
//! May need encryption if packets travel over external networks.
//!

use libnoders::Config;

struct Identity(u32);

enum Payload {
    Hello,
    Ping,
    Status,
    NewWork,
}

fn main() {
    Config::<Identity, Payload>::new().encrypt(|from: Identity, to: Identity, a: Vec<u8>| {
        let b: Vec<u8> = Vec::new();
        Ok(b)
    });
}
