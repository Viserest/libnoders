//!
//! Premade internet transport over TCP (std only).
//!
//! One packet is one short lived connection: a u32 big endian length, then the packet bytes.
//! These pieces are public so custom handlers (for example a mesh with next hop routing)
//! can reuse them with their own address lookup.
//!

use std::{
    io::{Read, Write},
    net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, RecvTimeoutError, channel},
    },
    thread,
    time::Duration,
};

use crate::{Address, NodeError, ReceiveFn, SendFn};

/// Largest packet accepted from the wire.
pub const MAX_FRAME: usize = 16 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(100);

/// Send one packet to an address.
pub fn send(addr: SocketAddr, bytes: &[u8]) -> Result<(), NodeError> {
    if bytes.len() > MAX_FRAME {
        return Err(NodeError::SendTcp);
    }
    let mut stream =
        TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT).map_err(|_| NodeError::SendTcp)?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|_| NodeError::SendTcp)?;
    stream
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .map_err(|_| NodeError::SendTcp)?;
    stream.write_all(bytes).map_err(|_| NodeError::SendTcp)?;
    stream.flush().map_err(|_| NodeError::SendTcp)?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn read_frame(mut stream: TcpStream) -> Option<Vec<u8>> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    let mut len = [0u8; 4];
    stream.read_exact(&mut len).ok()?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_FRAME {
        return None;
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// Listens on an address and hands out received packets. Stops listening when dropped.
pub struct Listener {
    rx: Mutex<Receiver<Vec<u8>>>,
    stop: Arc<AtomicBool>,
}

impl Listener {
    /// Start listening.
    pub fn bind(addr: SocketAddr) -> Result<Self, NodeError> {
        let listener = TcpListener::bind(addr).map_err(|_| NodeError::ReceiveTcp)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| NodeError::ReceiveTcp)?;
        let (tx, rx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        thread::spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let tx = tx.clone();
                        // A thread per connection so a slow peer can't block the others.
                        thread::spawn(move || {
                            if let Some(frame) = read_frame(stream) {
                                let _ = tx.send(frame);
                            }
                        });
                    }
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        Ok(Listener {
            rx: Mutex::new(rx),
            stop,
        })
    }

    /// Wait a short while for one packet. Returns `NodeError::Timeout` when none arrived.
    pub fn recv(&self) -> Result<Vec<u8>, NodeError> {
        let rx = self.rx.lock().map_err(|_| NodeError::ReceiveTcp)?;
        match rx.recv_timeout(POLL) {
            Ok(bytes) => Ok(bytes),
            Err(RecvTimeoutError::Timeout) => Err(NodeError::Timeout),
            Err(RecvTimeoutError::Disconnected) => Err(NodeError::ReceiveTcp),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// The premade send function. Sends to the address of the destination identity.
pub(crate) fn send_fn<I: Address + Into<(IpAddr, u16)>>() -> SendFn<I> {
    Box::new(|_from, to, bytes| {
        let (ip, port) = to.clone().into();
        send(SocketAddr::new(ip, port), &bytes)
    })
}

/// The premade receive function. Fails if the address can't be listened on.
pub(crate) fn receive_fn(addr: SocketAddr) -> Result<ReceiveFn, NodeError> {
    let listener = Listener::bind(addr)?;
    Ok(Box::new(move || listener.recv()))
}
