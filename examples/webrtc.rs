//!
//! Websocket- and WebRTC-like communication.
//!

use std::net::IpAddr;

use libnoders::Config;

struct Port(u16);
struct Identity(IpAddr, Port);

enum Payload {}

fn main() {
    Config::<Identity, Payload>::new().encrypt(|from: Identity, to: Identity, a: Vec<u8>| {
        let b: Vec<u8> = Vec::new();
        Ok(b)
    });
}
