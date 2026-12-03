use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    Address, DecryptionFn, EncryptionFn, Kind, NodeError, Packet, ReceiveFn, RequestFn, SendFn,
    signal, tcp, tls,
};

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Everything the listener thread needs. Shared through an Arc once the node starts.
struct Inner<I, P> {
    // Peers
    myself: I,
    join: Vec<I>,
    peers: Mutex<HashMap<I, Instant>>,
    // Functions
    encrypt_fn: Option<EncryptionFn<I, P>>,
    decrypt_fn: Option<DecryptionFn<I, P>>,
    send_fn: Option<SendFn<I>>,
    receive_fn: Option<ReceiveFn>,
    request_fn: Option<RequestFn<I, P>>,
    // Config
    max_peers: usize,
    peer_timeout: Duration,
    request_timeout: Duration,
    /// Problem found while a premade handler was installed. Reported by start().
    init_error: Option<NodeError>,
    // State
    pending: Mutex<HashMap<u64, (I, mpsc::Sender<Packet<I, P>>)>>,
    next_id: AtomicU64,
    running: AtomicBool,
}

pub struct Node<I, P> {
    inner: Arc<Inner<I, P>>,
    // Threads running this node.
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl<I: Address, P: Send + 'static> Node<I, P> {
    /// Create a new node config.
    /// You must install encryption/decryption functions and send/receive functions.
    /// Premade ones are available:
    /// - encryption_tls()
    /// - encryption_signal()
    /// - handler_tcp()
    ///
    /// or use `Node::new_default` for tls over tcp.
    pub fn new(id: I) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        Node {
            inner: Arc::new(Inner {
                myself: id,
                join: Vec::new(),
                peers: Mutex::new(HashMap::new()),
                encrypt_fn: None,
                decrypt_fn: None,
                send_fn: None,
                receive_fn: None,
                request_fn: None,
                max_peers: 128,
                peer_timeout: Duration::from_secs(30),
                request_timeout: Duration::from_secs(5),
                init_error: None,
                pending: Mutex::new(HashMap::new()),
                next_id: AtomicU64::new(nanos),
                running: AtomicBool::new(false),
            }),
            threads: Mutex::new(Vec::new()),
        }
    }

    /// Node with the defaults: tls encryption over tcp.
    pub fn new_default(id: I) -> Self
    where
        I: tls::KeysTrait + Into<(IpAddr, u16)>,
        P: Into<Vec<u8>> + TryFrom<Vec<u8>>,
    {
        Self::new(id).encryption_tls().handler_tcp()
    }

    /// Settings can only change before start().
    fn config(&mut self) -> &mut Inner<I, P> {
        Arc::get_mut(&mut self.inner).expect("configure a Node before calling start()")
    }

    /// Nodes to contact on start.
    pub fn join(mut self, peers: Vec<I>) -> Self {
        self.config().join = peers;
        self
    }
    /// How many peers are remembered. The one not heard from the longest is forgotten first.
    pub fn max_peers(mut self, max: usize) -> Self {
        self.config().max_peers = max.max(1);
        self
    }
    /// Peers not heard from for this long are forgotten.
    pub fn peer_timeout(mut self, timeout: Duration) -> Self {
        self.config().peer_timeout = timeout;
        self
    }
    /// How long send() waits for the answer.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config().request_timeout = timeout;
        self
    }

    /// Add encryption and decryption functions.
    /// Allows encrypting and decrypting using any algorithm.
    /// Both get (from, to, ..). Pass-through is possible by only converting the payload to bytes.
    pub fn encryption(
        mut self,
        encrypt_fn: impl Fn(&I, &I, P) -> Result<Vec<u8>, NodeError> + Send + Sync + 'static,
        decrypt_fn: impl Fn(&I, &I, Vec<u8>) -> Result<P, NodeError> + Send + Sync + 'static,
    ) -> Self {
        let c = self.config();
        c.encrypt_fn = Some(Box::new(encrypt_fn));
        c.decrypt_fn = Some(Box::new(decrypt_fn));
        self
    }
    /// Add tls encryption and decryption functions.
    /// Identity must store tls keys.
    /// Payload must be converted to and from bytes.
    pub fn encryption_tls(mut self) -> Self
    where
        I: tls::KeysTrait,
        P: Into<Vec<u8>> + TryFrom<Vec<u8>>,
    {
        let (e, d) = tls::handlers::<I, P>();
        let c = self.config();
        c.encrypt_fn = Some(e);
        c.decrypt_fn = Some(d);
        self
    }
    /// Add signal encryption and decryption functions.
    /// Identity must store signal keys.
    /// Payload must be converted to and from bytes.
    pub fn encryption_signal(mut self) -> Self
    where
        I: signal::KeysTrait,
        P: Into<Vec<u8>> + TryFrom<Vec<u8>>,
    {
        let (e, d) = signal::handlers::<I, P>();
        let c = self.config();
        c.encrypt_fn = Some(e);
        c.decrypt_fn = Some(d);
        self
    }

    /// Add send and receive functions.
    /// Allows sending over any protocol or physical medium.
    /// send gets (from, to, packet bytes). receive returns the bytes of one packet and should
    /// return `NodeError::Timeout` after a short wait when there is nothing yet.
    pub fn handler(
        mut self,
        send_fn: impl Fn(&I, &I, Vec<u8>) -> Result<(), NodeError> + Send + Sync + 'static,
        receive_fn: impl Fn() -> Result<Vec<u8>, NodeError> + Send + Sync + 'static,
    ) -> Self {
        let c = self.config();
        c.send_fn = Some(Box::new(send_fn));
        c.receive_fn = Some(Box::new(receive_fn));
        self
    }
    /// Add tcp send and receive functions.
    /// Sending over tcp requires ip address and port. The node listens on its own identity's address.
    pub fn handler_tcp(mut self) -> Self
    where
        I: Into<(IpAddr, u16)>,
    {
        let (ip, port) = self.inner.myself.clone().into();
        let received = tcp::receive_fn(SocketAddr::new(ip, port));
        let c = self.config();
        c.send_fn = Some(tcp::send_fn::<I>());
        match received {
            Ok(r) => c.receive_fn = Some(r),
            Err(e) => c.init_error = Some(e),
        }
        self
    }

    /// Answer requests (and handle one way packets). Return None to not answer.
    pub fn on_request(mut self, f: impl Fn(&I, P) -> Option<P> + Send + Sync + 'static) -> Self {
        self.config().request_fn = Some(Box::new(f));
        self
    }

    /// Start listening for incoming packets on a new thread.
    pub fn start(&self) -> Result<(), NodeError> {
        let c = &self.inner;
        c.configured()?;
        if c.running.swap(true, Ordering::SeqCst) {
            return Err(NodeError::AlreadyRunning);
        }
        for peer in &c.join {
            c.touch(peer);
        }
        let inner = self.inner.clone();
        lock(&self.threads).push(thread::spawn(move || inner.listen()));
        Ok(())
    }

    /// Stop listening and wait for the listener thread.
    pub fn stop(&self) {
        self.inner.running.store(false, Ordering::SeqCst);
        let handles: Vec<_> = lock(&self.threads).drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }

    /// Send a payload and wait for the response from `to`.
    /// Packet -> Encrypted -> Send -> Receive -> Decrypted -> Packet.
    /// The response's `from` and `payload` are public fields.
    pub fn send(&self, to: &I, payload: P) -> Result<Packet<I, P>, NodeError> {
        let c = &self.inner;
        c.ready()?;
        let id = c.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        lock(&c.pending).insert(id, (to.clone(), tx));
        let packet =
            Packet::new(c.myself.clone(), to.clone(), payload).with_kind(Kind::Request, id);
        if let Err(e) = c.transmit(packet) {
            lock(&c.pending).remove(&id);
            return Err(e);
        }
        match rx.recv_timeout(c.request_timeout) {
            Ok(response) => Ok(response),
            Err(_) => {
                lock(&c.pending).remove(&id);
                Err(NodeError::Timeout)
            }
        }
    }

    /// Send a payload and don't wait for anything.
    pub fn notify(&self, to: &I, payload: P) -> Result<(), NodeError> {
        let c = &self.inner;
        c.configured()?;
        c.transmit(Packet::new(c.myself.clone(), to.clone(), payload))
    }

    /// The peers heard from (or joined) and not timed out.
    pub fn peers(&self) -> Vec<I> {
        lock(&self.inner.peers).keys().cloned().collect()
    }

    /// The identity of this node.
    pub fn identity(&self) -> &I {
        &self.inner.myself
    }
}

impl<I, P> Drop for Node<I, P> {
    fn drop(&mut self) {
        self.inner.running.store(false, Ordering::SeqCst);
        let handles: Vec<_> = lock(&self.threads).drain(..).collect();
        for h in handles {
            let _ = h.join();
        }
    }
}

impl<I: Address, P: Send + 'static> Inner<I, P> {
    fn configured(&self) -> Result<(), NodeError> {
        if let Some(e) = &self.init_error {
            return Err(e.clone());
        }
        if self.encrypt_fn.is_none() || self.decrypt_fn.is_none() {
            return Err(NodeError::NotConfigured("encryption"));
        }
        if self.send_fn.is_none() || self.receive_fn.is_none() {
            return Err(NodeError::NotConfigured("handler"));
        }
        Ok(())
    }

    fn ready(&self) -> Result<(), NodeError> {
        self.configured()?;
        if !self.running.load(Ordering::SeqCst) {
            return Err(NodeError::NotRunning);
        }
        Ok(())
    }

    /// Remember that a peer was just seen.
    fn touch(&self, peer: &I) {
        let mut peers = lock(&self.peers);
        if !peers.contains_key(peer) && peers.len() >= self.max_peers {
            let oldest = peers
                .iter()
                .min_by_key(|(_, seen)| **seen)
                .map(|(k, _)| k.clone());
            if let Some(old) = oldest {
                peers.remove(&old);
            }
        }
        peers.insert(peer.clone(), Instant::now());
    }

    fn prune(&self) {
        let timeout = self.peer_timeout;
        lock(&self.peers).retain(|_, seen| seen.elapsed() < timeout);
    }

    /// Packet -> Encrypt -> Send.
    fn transmit(&self, packet: Packet<I, P>) -> Result<(), NodeError> {
        let encrypt = self
            .encrypt_fn
            .as_ref()
            .ok_or(NodeError::NotConfigured("encryption"))?;
        let send = self
            .send_fn
            .as_ref()
            .ok_or(NodeError::NotConfigured("handler"))?;
        let to = packet.to.clone();
        let bytes = packet.encode(encrypt)?;
        send(&self.myself, &to, bytes)
    }

    /// Listener thread: Receive -> Decrypt -> dispatch.
    fn listen(self: Arc<Self>) {
        let Some(receive) = self.receive_fn.as_ref() else {
            return;
        };
        let mut last_prune = Instant::now();
        while self.running.load(Ordering::SeqCst) {
            match receive() {
                Ok(bytes) => self.handle(bytes),
                Err(NodeError::Timeout) => {}
                Err(_) => thread::sleep(Duration::from_millis(50)),
            }
            if last_prune.elapsed() >= Duration::from_secs(1) {
                self.prune();
                last_prune = Instant::now();
            }
        }
    }

    fn handle(self: &Arc<Self>, bytes: Vec<u8>) {
        let Ok(mut raw) = Packet::<I, Vec<u8>>::decode(&bytes) else {
            return;
        };

        // Not for us: pass it along if it has hops left. The payload stays encrypted.
        if raw.to != self.myself {
            if raw.hops == 0 {
                return;
            }
            raw.hops -= 1;
            if let (Some(send), Ok(bytes)) = (self.send_fn.as_ref(), raw.to_bytes()) {
                let _ = send(&self.myself, &raw.to, bytes);
            }
            return;
        }
        // Decoded identities only know what is in the packet. Use the full local identity.
        raw.to = self.myself.clone();

        let Some(decrypt) = self.decrypt_fn.as_ref() else {
            return;
        };
        let Ok(packet) = raw.decrypt(decrypt) else {
            return;
        };
        self.touch(&packet.from);

        match packet.kind {
            Kind::Response => {
                let mut pending = lock(&self.pending);
                if pending
                    .get(&packet.id)
                    .is_some_and(|(expected, _)| *expected == packet.from)
                {
                    if let Some((_, tx)) = pending.remove(&packet.id) {
                        let _ = tx.send(packet);
                    }
                }
            }
            Kind::Request | Kind::Oneway => {
                if self.request_fn.is_some() {
                    // Own thread so a slow handler (or one which sends itself) can't stall receiving.
                    let inner = self.clone();
                    thread::spawn(move || inner.answer(packet));
                }
            }
        }
    }

    fn answer(&self, packet: Packet<I, P>) {
        let Packet {
            kind,
            id,
            from,
            payload,
            ..
        } = packet;
        let Some(handler) = self.request_fn.as_ref() else {
            return;
        };
        let reply = handler(&from, payload);
        if let (Kind::Request, Some(reply)) = (kind, reply) {
            let _ = self.transmit(
                Packet::new(self.myself.clone(), from, reply).with_kind(Kind::Response, id),
            );
        }
    }
}
