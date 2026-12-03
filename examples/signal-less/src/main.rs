//!
//! Signal protocol concepts (X3DH, Double Ratchet) but there is no server.
//! Note: both nodes must be online for a message to send.
//!
//! Run: cargo run -p signal-less
//!

use std::{
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr},
    thread,
    time::Duration,
};

use libnoders::{
    Address, Node, crypto, signal,
    wire::{Reader, Writer},
};

#[derive(Clone)]
struct Identity {
    name: String,
    port: u16,
    identity_public: [u8; 32],
    prekey_public: [u8; 32],
    identity_secret: Option<[u8; 32]>,
    prekey_secret: Option<[u8; 32]>,
}

impl Identity {
    /// `name` as seen by `local`. Only the local identity gets its secret keys.
    fn new(name: &str, port: u16, local: &str) -> Self {
        // Keys derived from the name so the demo needs no key files. Never do this for real.
        let ik = crypto::sha256(format!("signal-ik-{name}").as_bytes());
        let spk = crypto::sha256(format!("signal-spk-{name}").as_bytes());
        Identity {
            name: name.to_string(),
            port,
            identity_public: crypto::x25519_public(&ik),
            prekey_public: crypto::x25519_public(&spk),
            identity_secret: (name == local).then_some(ik),
            prekey_secret: (name == local).then_some(spk),
        }
    }
}
impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}
impl Eq for Identity {}
impl Hash for Identity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}
impl Address for Identity {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.str(&self.name)
            .u16(self.port)
            .raw(&self.identity_public)
            .raw(&self.prekey_public);
        w.finish()
    }
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let name = r.str()?;
        let port = r.u16()?;
        let (identity_public, prekey_public) = (r.array32()?, r.array32()?);
        (r.remaining() == 0).then_some(Identity {
            name,
            port,
            identity_public,
            prekey_public,
            identity_secret: None,
            prekey_secret: None,
        })
    }
}
impl From<Identity> for (IpAddr, u16) {
    fn from(i: Identity) -> Self {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), i.port)
    }
}
impl signal::KeysTrait for Identity {
    fn signal_identity_public(&self) -> [u8; 32] {
        self.identity_public
    }
    fn signal_prekey_public(&self) -> [u8; 32] {
        self.prekey_public
    }
    fn signal_identity_secret(&self) -> Option<[u8; 32]> {
        self.identity_secret
    }
    fn signal_prekey_secret(&self) -> Option<[u8; 32]> {
        self.prekey_secret
    }
}

/// The payload is just text.
#[derive(Debug)]
struct Payload(String);

impl From<Payload> for Vec<u8> {
    fn from(p: Payload) -> Vec<u8> {
        p.0.into_bytes()
    }
}
impl TryFrom<Vec<u8>> for Payload {
    type Error = std::string::FromUtf8Error;
    fn try_from(bytes: Vec<u8>) -> Result<Self, Self::Error> {
        String::from_utf8(bytes).map(Payload)
    }
}

fn main() {
    let (alice_port, bob_port) = (36301, 36302);
    let bob_for_alice = Identity::new("Bob", bob_port, "Alice");

    let alice = Node::<Identity, Payload>::new(Identity::new("Alice", alice_port, "Alice"))
        .encryption_signal()
        .handler_tcp();
    let bob = Node::<Identity, Payload>::new(Identity::new("Bob", bob_port, "Bob"))
        .encryption_signal()
        .handler_tcp()
        .on_request(|from, Payload(text)| {
            println!("  Bob read \"{text}\" from {}", from.name);
            Some(Payload(format!("got \"{text}\"")))
        });
    alice.start().expect("alice start");
    bob.start().expect("bob start");
    thread::sleep(Duration::from_millis(100));

    // The first message starts the session (X3DH), every answer turns the ratchet.
    for text in ["hello Bob", "are you there?", "see you tomorrow"] {
        match alice.send(&bob_for_alice, Payload(text.into())) {
            Ok(res) => println!(
                "Alice got \"{}\" back from {}",
                res.payload.0, res.from.name
            ),
            Err(e) => println!("Alice got an error: {e}"),
        }
    }

    // Without a server nobody holds messages for an offline node.
    drop(bob);
    thread::sleep(Duration::from_millis(200));
    println!(
        "\nBob is offline, Alice sends: {:?}",
        alice
            .send(&bob_for_alice, Payload("anyone?".into()))
            .map(|_| ())
    );
}
