//!
//! Mesh network communication.
//! Good encryption (signal style, end to end).
//! Has multiple physical mediums the packet can travel over (only the internet one is wired up here).
//!
//! Node A can't reach node C directly: A -> B -> C. A sends to C, B forwards the packet
//! without being able to read it.
//!
//! Run: cargo run -p mesh-net
//!

use std::{
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use libnoders::{
    Address, Node, NodeError, crypto, signal,
    tcp::{self, Listener},
    wire::{Reader, Writer},
};

#[derive(Clone)]
enum Medium {
    /// Ip Address, Port
    Internet(IpAddr, u16),
    /// Frequency, Bandwidth
    Radio(u64, u64),
    /// Distance, Theta, Azimuth
    Mirror(u64, f64, f64),
}

/// Latitude, Longitude, Height
#[derive(Debug)]
struct Location(f64, f64, f64);

/// Weather events
#[derive(Debug, Clone, Copy)]
enum Weather {
    Clear,
    Cloudy,
    Raining,
    Snowing,
}

/// Peer identity type
#[derive(Clone)]
struct Identity {
    id: u8,
    medium: Medium,
    identity_public: [u8; 32],
    prekey_public: [u8; 32],
    identity_secret: Option<[u8; 32]>,
    prekey_secret: Option<[u8; 32]>,
}

impl Identity {
    /// Node `id` as seen by node `local`. Only the local identity gets its secret keys.
    fn new(id: u8, medium: Medium, local: u8) -> Self {
        // Keys derived from the id so the demo needs no key files. Never do this for real.
        let ik = crypto::sha256(format!("mesh-ik-{id}").as_bytes());
        let spk = crypto::sha256(format!("mesh-spk-{id}").as_bytes());
        Identity {
            id,
            medium,
            identity_public: crypto::x25519_public(&ik),
            prekey_public: crypto::x25519_public(&spk),
            identity_secret: (id == local).then_some(ik),
            prekey_secret: (id == local).then_some(spk),
        }
    }
    fn internet(id: u8, port: u16, local: u8) -> Self {
        Self::new(
            id,
            Medium::Internet(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            local,
        )
    }
}
impl PartialEq for Identity {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}
impl Eq for Identity {}
impl Hash for Identity {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}
impl Address for Identity {
    fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.id);
        match &self.medium {
            Medium::Internet(ip, port) => {
                let ip = match ip {
                    IpAddr::V4(ip) => ip.octets(),
                    // Only v4 in this example.
                    IpAddr::V6(_) => [0; 4],
                };
                w.u8(0).raw(&ip).u16(*port)
            }
            Medium::Radio(freq, bandwidth) => w.u8(1).u64(*freq).u64(*bandwidth),
            Medium::Mirror(distance, theta, azimuth) => w
                .u8(2)
                .u64(*distance)
                .u64(theta.to_bits())
                .u64(azimuth.to_bits()),
        };
        w.raw(&self.identity_public).raw(&self.prekey_public);
        w.finish()
    }
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let id = r.u8()?;
        let medium = match r.u8()? {
            0 => {
                let ip: [u8; 4] = r.take(4)?.try_into().ok()?;
                Medium::Internet(IpAddr::V4(ip.into()), r.u16()?)
            }
            1 => Medium::Radio(r.u64()?, r.u64()?),
            2 => Medium::Mirror(r.u64()?, f64::from_bits(r.u64()?), f64::from_bits(r.u64()?)),
            _ => return None,
        };
        let identity_public = r.array32()?;
        let prekey_public = r.array32()?;
        (r.remaining() == 0).then_some(Identity {
            id,
            medium,
            identity_public,
            prekey_public,
            identity_secret: None,
            prekey_secret: None,
        })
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

/// Peer packet payload
#[derive(Debug)]
enum Payload {
    /// Request time
    ReqTime,
    ResTime(u64),
    /// Request location
    ReqLocation,
    ResLocation(Location),
    /// Request weather
    ReqWeather,
    ResWeather(Weather),
}

impl From<Payload> for Vec<u8> {
    fn from(p: Payload) -> Vec<u8> {
        let mut w = Writer::new();
        match p {
            Payload::ReqTime => w.u8(0),
            Payload::ResTime(t) => w.u8(1).u64(t),
            Payload::ReqLocation => w.u8(2),
            Payload::ResLocation(Location(a, b, c)) => {
                w.u8(3).u64(a.to_bits()).u64(b.to_bits()).u64(c.to_bits())
            }
            Payload::ReqWeather => w.u8(4),
            Payload::ResWeather(x) => w.u8(5).u8(x as u8),
        };
        w.finish()
    }
}
impl TryFrom<Vec<u8>> for Payload {
    type Error = ();
    fn try_from(bytes: Vec<u8>) -> Result<Self, ()> {
        let mut r = Reader::new(&bytes);
        let f = |r: &mut Reader| r.u64().map(f64::from_bits).ok_or(());
        Ok(match r.u8().ok_or(())? {
            0 => Payload::ReqTime,
            1 => Payload::ResTime(r.u64().ok_or(())?),
            2 => Payload::ReqLocation,
            3 => Payload::ResLocation(Location(f(&mut r)?, f(&mut r)?, f(&mut r)?)),
            4 => Payload::ReqWeather,
            5 => Payload::ResWeather(match r.u8().ok_or(())? {
                0 => Weather::Clear,
                1 => Weather::Cloudy,
                2 => Weather::Raining,
                3 => Weather::Snowing,
                _ => return Err(()),
            }),
            _ => return Err(()),
        })
    }
}

/// Build a node which talks to its direct neighbours over tcp and sends everything else
/// to the first neighbour (the gateway).
fn mesh_node(me: Identity, neighbours: Vec<Identity>) -> Node<Identity, Payload> {
    let Medium::Internet(ip, port) = me.medium.clone() else {
        panic!("this node needs the internet")
    };
    let listener = Listener::bind(SocketAddr::new(ip, port)).expect("bind");
    let name = (b'A' + me.id - 1) as char;
    Node::<Identity, Payload>::new(me)
        .encryption_signal()
        .handler(
            move |_from, to, bytes| {
                let hop = neighbours
                    .iter()
                    .find(|n| n.id == to.id)
                    .unwrap_or(&neighbours[0]);
                println!(
                    "  [{name}] {} bytes for node {} go to node {}",
                    bytes.len(),
                    to.id,
                    hop.id
                );
                match &hop.medium {
                    Medium::Internet(ip, port) => tcp::send(SocketAddr::new(*ip, *port), &bytes),
                    // Radio and mirror transfer would be done here.
                    Medium::Radio(..) | Medium::Mirror(..) => Err(NodeError::Send),
                }
            },
            move || listener.recv(),
        )
}

fn main() {
    let (pa, pb, pc) = (36101, 36102, 36103);
    // Who each node can reach directly (as that node sees them).
    let a = mesh_node(
        Identity::internet(1, pa, 1),
        vec![Identity::internet(2, pb, 1)],
    );
    let b = mesh_node(
        Identity::internet(2, pb, 2),
        vec![Identity::internet(1, pa, 2), Identity::internet(3, pc, 2)],
    );
    let c = mesh_node(
        Identity::internet(3, pc, 3),
        vec![Identity::internet(2, pb, 3)],
    )
    .on_request(|from, payload| {
        println!("  node C got {payload:?} from node {}", from.id);
        match payload {
            Payload::ReqTime => Some(Payload::ResTime(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            )),
            Payload::ReqLocation => Some(Payload::ResLocation(Location(48.858, 2.294, 35.0))),
            Payload::ReqWeather => Some(Payload::ResWeather(Weather::Raining)),
            _ => None,
        }
    });
    for n in [&a, &b, &c] {
        n.start().expect("start");
    }
    thread::sleep(Duration::from_millis(100));

    // A only knows C by identity. B forwards but never decrypts.
    let to_c = Identity::internet(3, pc, 1);
    for request in [Payload::ReqTime, Payload::ReqLocation, Payload::ReqWeather] {
        match a.send(&to_c, request) {
            Ok(res) => println!("A got {:?} from node {}\n", res.payload, res.from.id),
            Err(e) => println!("A got an error: {e}\n"),
        }
    }
    println!(
        "B forwarded everything but decrypted nothing, so it learned no peers: {:?}",
        b.peers().iter().map(|p| p.id).collect::<Vec<_>>()
    );
}
