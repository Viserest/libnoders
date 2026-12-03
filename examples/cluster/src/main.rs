//!
//! Server cluster mesh network communication.
//! Uses the default stack: tls encryption over tcp.
//!
//! One coordinator talks to two workers. The payload is versioned inside a main payload enum:
//! worker 3 is an "old" node which only knows V1, worker 2 already answers with V2.
//!
//! Run: cargo run -p cluster
//!

use std::{
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr},
    thread,
    time::Duration,
};

use libnoders::{
    Address, Node, crypto, tls,
    wire::{Reader, Writer},
};

#[derive(Clone)]
struct Identity {
    id: u32,
    ip: Ipv4Addr,
    port: u16,
    public: [u8; 32],
    secret: Option<[u8; 32]>,
}

impl Identity {
    /// The identity of node `id` as seen by node `local`. Only the local identity gets its secret key.
    fn new(id: u32, port: u16, local: u32) -> Self {
        // Keys derived from the id so the demo needs no key files. Never do this for real.
        let secret = crypto::sha256(format!("cluster-demo-{id}").as_bytes());
        Identity {
            id,
            ip: Ipv4Addr::LOCALHOST,
            port,
            public: crypto::x25519_public(&secret),
            secret: (id == local).then_some(secret),
        }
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
        w.u32(self.id)
            .raw(&self.ip.octets())
            .u16(self.port)
            .raw(&self.public);
        w.finish()
    }
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let id = r.u32()?;
        let ip: [u8; 4] = r.take(4)?.try_into().ok()?;
        let port = r.u16()?;
        let public = r.array32()?;
        (r.remaining() == 0).then_some(Identity {
            id,
            ip: ip.into(),
            port,
            public,
            secret: None,
        })
    }
}
impl From<Identity> for (IpAddr, u16) {
    fn from(i: Identity) -> Self {
        (IpAddr::V4(i.ip), i.port)
    }
}
impl tls::KeysTrait for Identity {
    fn tls_public(&self) -> [u8; 32] {
        self.public
    }
    fn tls_secret(&self) -> Option<[u8; 32]> {
        self.secret
    }
}

#[derive(Debug)]
enum PayloadV1 {
    Ping(u64),
    Pong(u64),
    Status,
    StatusReport { load: u32 },
    NewWork(String),
    Accepted,
}

#[derive(Debug)]
enum PayloadV2 {
    /// V2 adds the number of running jobs.
    StatusReport { load: u32, jobs: u32 },
}

#[derive(Debug)]
enum Payload {
    V1(PayloadV1),
    V2(PayloadV2),
}

impl From<Payload> for Vec<u8> {
    fn from(p: Payload) -> Vec<u8> {
        let mut w = Writer::new();
        match p {
            Payload::V1(v) => {
                w.u8(1);
                match v {
                    PayloadV1::Ping(n) => w.u8(0).u64(n),
                    PayloadV1::Pong(n) => w.u8(1).u64(n),
                    PayloadV1::Status => w.u8(2),
                    PayloadV1::StatusReport { load } => w.u8(3).u32(load),
                    PayloadV1::NewWork(job) => w.u8(4).str(&job),
                    PayloadV1::Accepted => w.u8(5),
                };
            }
            Payload::V2(PayloadV2::StatusReport { load, jobs }) => {
                w.u8(2).u8(0).u32(load).u32(jobs);
            }
        }
        w.finish()
    }
}

impl TryFrom<Vec<u8>> for Payload {
    type Error = ();
    fn try_from(bytes: Vec<u8>) -> Result<Self, ()> {
        let mut r = Reader::new(&bytes);
        let version = r.u8().ok_or(())?;
        let tag = r.u8().ok_or(())?;
        let payload = match (version, tag) {
            (1, 0) => Payload::V1(PayloadV1::Ping(r.u64().ok_or(())?)),
            (1, 1) => Payload::V1(PayloadV1::Pong(r.u64().ok_or(())?)),
            (1, 2) => Payload::V1(PayloadV1::Status),
            (1, 3) => Payload::V1(PayloadV1::StatusReport {
                load: r.u32().ok_or(())?,
            }),
            (1, 4) => Payload::V1(PayloadV1::NewWork(r.str().ok_or(())?)),
            (1, 5) => Payload::V1(PayloadV1::Accepted),
            (2, 0) => Payload::V2(PayloadV2::StatusReport {
                load: r.u32().ok_or(())?,
                jobs: r.u32().ok_or(())?,
            }),
            _ => return Err(()),
        };
        Ok(payload)
    }
}

/// A worker. `new_version` workers answer status requests with V2.
fn worker(id: u32, port: u16, new_version: bool) -> Node<Identity, Payload> {
    Node::<Identity, Payload>::new_default(Identity::new(id, port, id)).on_request(
        move |from, payload| {
            println!("  worker {id} got {payload:?} from node {}", from.id);
            match payload {
                Payload::V1(PayloadV1::Ping(n)) => Some(Payload::V1(PayloadV1::Pong(n))),
                Payload::V1(PayloadV1::Status) if new_version => {
                    Some(Payload::V2(PayloadV2::StatusReport {
                        load: 40 + id,
                        jobs: 3,
                    }))
                }
                Payload::V1(PayloadV1::Status) => {
                    Some(Payload::V1(PayloadV1::StatusReport { load: 40 + id }))
                }
                Payload::V1(PayloadV1::NewWork(_)) => Some(Payload::V1(PayloadV1::Accepted)),
                _ => None,
            }
        },
    )
}

fn main() {
    // Workers know the coordinator's identity only through packets, so they need no join list.
    let workers = [worker(2, 36002, true), worker(3, 36003, false)];
    let worker_ids = [Identity::new(2, 36002, 1), Identity::new(3, 36003, 1)];
    for w in &workers {
        w.start().expect("worker start");
    }

    let coordinator = Node::<Identity, Payload>::new_default(Identity::new(1, 36001, 1))
        .join(worker_ids.to_vec());
    coordinator.start().expect("coordinator start");
    thread::sleep(Duration::from_millis(100));

    for w in &worker_ids {
        println!("coordinator -> node {}", w.id);
        for request in [
            PayloadV1::Ping(7),
            PayloadV1::Status,
            PayloadV1::NewWork("compile".into()),
        ] {
            match coordinator.send(w, Payload::V1(request)) {
                Ok(res) => println!("  answer from node {}: {:?}", res.from.id, res.payload),
                Err(e) => println!("  error: {e}"),
            }
        }
    }

    // A node which is not running.
    let missing = Identity::new(4, 36004, 1);
    println!(
        "coordinator -> node 4 (not running): {:?}",
        coordinator
            .send(&missing, Payload::V1(PayloadV1::Ping(1)))
            .map(|_| ())
    );
    println!("coordinator knows {} peers", coordinator.peers().len());
}
