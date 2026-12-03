//! Node behaviour over an in-memory transport (custom handler, pass-through encryption).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use libnoders::{Address, Node, NodeError};

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Id(u32);
impl Address for Id {
    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }
    fn from_bytes(b: &[u8]) -> Option<Self> {
        Some(Id(u32::from_be_bytes(b.try_into().ok()?)))
    }
}

type Wires = Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>;

/// A node on a fake network. Pass-through encryption: the payload is just bytes.
fn node(id: u32, wires: &Wires) -> Node<Id, Vec<u8>> {
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    wires.lock().unwrap().insert(id, tx);
    let wires = wires.clone();
    let rx = Mutex::new(rx);
    Node::new(Id(id))
        .encryption(|_from, _to, payload| Ok(payload), |_from, _to, bytes| Ok(bytes))
        .handler(
            move |_from, to, bytes| {
                let tx = wires.lock().unwrap().get(&to.0).cloned().ok_or(NodeError::Send)?;
                tx.send(bytes).map_err(|_| NodeError::Send)
            },
            move || rx.lock().unwrap().recv_timeout(Duration::from_millis(20)).map_err(|_| NodeError::Timeout),
        )
}

#[test]
fn request_and_response_over_custom_handler() {
    let wires = Wires::default();
    let a = node(1, &wires);
    let b = node(2, &wires).on_request(|from, mut payload| {
        payload.extend_from_slice(format!(" from {}", from.0).as_bytes());
        Some(payload)
    });
    a.start().unwrap();
    b.start().unwrap();
    let res = a.send(&Id(2), b"hello".to_vec()).unwrap();
    assert_eq!(res.from, Id(2));
    assert_eq!(res.payload, b"hello from 1");
    assert!(b.peers().contains(&Id(1)));
}

#[test]
fn packets_are_forwarded_by_hops() {
    // 1 -> 2 -> 3: node 1 only has a wire to node 2, node 2 passes it on.
    let (tx2, rx2) = mpsc::channel::<Vec<u8>>();
    let (tx3, rx3) = mpsc::channel::<Vec<u8>>();
    let (tx1, rx1) = mpsc::channel::<Vec<u8>>();
    let to_2 = tx2.clone();
    let recv = |rx: mpsc::Receiver<Vec<u8>>| {
        let rx = Mutex::new(rx);
        move || rx.lock().unwrap().recv_timeout(Duration::from_millis(20)).map_err(|_| NodeError::Timeout)
    };
    let passthrough = |n: Node<Id, Vec<u8>>| n.encryption(|_, _, p| Ok(p), |_, _, b| Ok(b));
    let n1 = passthrough(Node::new(Id(1))).handler(move |_, _, b| to_2.send(b).map_err(|_| NodeError::Send), recv(rx1));
    let (t1, t3) = (tx1.clone(), tx3.clone());
    let n2 = passthrough(Node::new(Id(2))).handler(
        move |_, to, b| match to.0 {
            1 => t1.send(b).map_err(|_| NodeError::Send),
            3 => t3.send(b).map_err(|_| NodeError::Send),
            _ => Err(NodeError::Send),
        },
        recv(rx2),
    );
    let n3 = passthrough(Node::new(Id(3)))
        .handler(move |_, _, b| tx2.send(b).map_err(|_| NodeError::Send), recv(rx3))
        .on_request(|_, p| Some(p.into_iter().rev().collect()));
    for n in [&n1, &n2, &n3] {
        n.start().unwrap();
    }
    let res = n1.send(&Id(3), b"abc".to_vec()).unwrap();
    assert_eq!((res.from, res.payload), (Id(3), b"cba".to_vec()));
    // Node 2 forwarded without ever decrypting for itself.
    assert!(n2.peers().is_empty());
}

#[test]
fn unanswered_and_unconfigured() {
    let wires = Wires::default();
    let a = node(1, &wires).request_timeout(Duration::from_millis(100));
    let _b = node(2, &wires); // no on_request handler: never answers
    assert_eq!(a.send(&Id(2), vec![]).unwrap_err(), NodeError::NotRunning);
    a.start().unwrap();
    assert_eq!(a.start().unwrap_err(), NodeError::AlreadyRunning);
    assert_eq!(a.send(&Id(2), vec![]).unwrap_err(), NodeError::Timeout);
    assert_eq!(a.send(&Id(99), vec![]).unwrap_err(), NodeError::Send);
    a.stop();
    assert_eq!(a.send(&Id(2), vec![]).unwrap_err(), NodeError::NotRunning);

    let bare = Node::<Id, Vec<u8>>::new(Id(5));
    assert_eq!(bare.start().unwrap_err(), NodeError::NotConfigured("encryption"));
}

#[test]
fn one_way_notify_reaches_handler() {
    let wires = Wires::default();
    let a = node(1, &wires);
    let (seen_tx, seen_rx) = mpsc::channel();
    let seen_tx = Mutex::new(seen_tx);
    let b = node(2, &wires).on_request(move |from, p| {
        seen_tx.lock().unwrap().send((from.clone(), p)).unwrap();
        None
    });
    a.start().unwrap();
    b.start().unwrap();
    a.notify(&Id(2), b"fyi".to_vec()).unwrap();
    assert_eq!(seen_rx.recv_timeout(Duration::from_secs(2)).unwrap(), (Id(1), b"fyi".to_vec()));
}
