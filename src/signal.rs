//!
//! Premade "signal" encryption: X3DH-like session setup and a Double Ratchet.
//!
//! There is no key server. Each identity carries its long term identity key and a prekey
//! (like a published prekey bundle), and the peers learn those from the `Identity` values
//! they exchange out of band. Consequences:
//! - Both nodes need the other's identity to be able to start a session.
//! - The prekey bundle is not signed (identity authenticity comes from how the identities
//!   were shared) and there are no one time prekeys.
//! - Both nodes must be online for a message to send: there is no server to hold messages.
//!   Either node may start the session by sending first.
//!
//! The first message(s) to a peer carry an ephemeral key (X3DH), after the peer answers,
//! the ratchet moves forward with every new DH key, giving forward secrecy and
//! post compromise security. Lost and out of order packets are tolerated (up to 1000 skipped).
//! Sessions only live in memory: if one node restarts, both nodes need to restart to start over.
//! If both sides start a session at the same moment, the session started by the identity
//! with the lower bytes is kept and the other side's first messages may be lost (retry).
//!

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use crate::{
    Address, DecryptionFn, EncryptionFn, NodeError,
    crypto::{aead_open, aead_seal, hkdf, hmac_sha256, x25519, x25519_keypair},
    wire::{Reader, Writer},
};

/// Maximum number of messages one chain may skip.
const MAX_SKIP: u32 = 1000;

/// Identities which can be used with `encryption_signal`.
pub trait KeysTrait {
    /// Long term X25519 identity public key.
    fn signal_identity_public(&self) -> [u8; 32];
    /// X25519 prekey public key.
    fn signal_prekey_public(&self) -> [u8; 32];
    /// Identity secret key. Only return Some for the identity of the local node.
    fn signal_identity_secret(&self) -> Option<[u8; 32]>;
    /// Prekey secret key. Only return Some for the identity of the local node.
    fn signal_prekey_secret(&self) -> Option<[u8; 32]>;
}

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Result<[u8; 32], NodeError> {
    let out = x25519(secret, public);
    if out == [0u8; 32] {
        Err(NodeError::Crypto)
    } else {
        Ok(out)
    }
}

fn kdf_rk(root: &[u8; 32], dh_out: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let out = hkdf(root, dh_out, b"libnoders-signal-rk", 64);
    (out[..32].try_into().unwrap(), out[32..].try_into().unwrap())
}

fn kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (hmac_sha256(ck, &[2]), hmac_sha256(ck, &[1]))
}

fn message_key_nonce(mk: &[u8; 32]) -> ([u8; 32], [u8; 12]) {
    let out = hkdf(&[], mk, b"libnoders-signal-msg", 44);
    (out[..32].try_into().unwrap(), out[32..].try_into().unwrap())
}

fn x3dh_secret(dh1: [u8; 32], dh2: [u8; 32], dh3: [u8; 32]) -> [u8; 32] {
    let mut ikm = vec![0xFFu8; 32];
    ikm.extend_from_slice(&dh1);
    ikm.extend_from_slice(&dh2);
    ikm.extend_from_slice(&dh3);
    hkdf(&[0u8; 32], &ikm, b"libnoders-signal-x3dh", 32)
        .try_into()
        .unwrap()
}

#[derive(Clone)]
struct Session {
    root: [u8; 32],
    dhs_secret: [u8; 32],
    dhs_public: [u8; 32],
    dhr: Option<[u8; 32]>,
    cks: Option<[u8; 32]>,
    ckr: Option<[u8; 32]>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: HashMap<([u8; 32], u32), [u8; 32]>,
    /// Our ephemeral key, attached to outgoing messages until the peer answered.
    init_ek: Option<[u8; 32]>,
    /// The peer's ephemeral key which created this session when the peer started it.
    peer_ek: Option<[u8; 32]>,
    started_by_us: bool,
    received_any: bool,
}

impl Session {
    /// Start a session towards `to`.
    fn alice<I: KeysTrait>(from: &I, to: &I) -> Result<Self, NodeError> {
        let ik = from.signal_identity_secret().ok_or(NodeError::NoSession)?;
        let spk_b = to.signal_prekey_public();
        let (ek_secret, ek_public) = x25519_keypair()?;
        let sk = x3dh_secret(
            dh(&ik, &spk_b)?,
            dh(&ek_secret, &to.signal_identity_public())?,
            dh(&ek_secret, &spk_b)?,
        );
        let (dhs_secret, dhs_public) = x25519_keypair()?;
        let (root, cks) = kdf_rk(&sk, &dh(&dhs_secret, &spk_b)?);
        Ok(Session {
            root,
            dhs_secret,
            dhs_public,
            dhr: Some(spk_b),
            cks: Some(cks),
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            init_ek: Some(ek_public),
            peer_ek: None,
            started_by_us: true,
            received_any: false,
        })
    }

    /// Accept a session which `from` started with ephemeral key `ek`. `to` is the local identity.
    fn bob<I: KeysTrait>(from: &I, to: &I, ek: [u8; 32]) -> Result<Self, NodeError> {
        let ik = to.signal_identity_secret().ok_or(NodeError::NoSession)?;
        let spk = to.signal_prekey_secret().ok_or(NodeError::NoSession)?;
        let sk = x3dh_secret(
            dh(&spk, &from.signal_identity_public())?,
            dh(&ik, &ek)?,
            dh(&spk, &ek)?,
        );
        Ok(Session {
            root: sk,
            dhs_secret: spk,
            dhs_public: to.signal_prekey_public(),
            dhr: None,
            cks: None,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            init_ek: None,
            peer_ek: Some(ek),
            started_by_us: false,
            received_any: false,
        })
    }

    fn skip(&mut self, until: u32) -> Result<(), NodeError> {
        if let Some(mut ck) = self.ckr {
            if until as u64 > self.nr as u64 + MAX_SKIP as u64 {
                return Err(NodeError::DecryptionSignal);
            }
            let dhr = self.dhr.ok_or(NodeError::DecryptionSignal)?;
            while self.nr < until {
                let (next, mk) = kdf_ck(&ck);
                ck = next;
                self.skipped.insert((dhr, self.nr), mk);
                self.nr += 1;
            }
            self.ckr = Some(ck);
        }
        Ok(())
    }

    fn dh_ratchet(&mut self, dhr: [u8; 32]) -> Result<(), NodeError> {
        self.pn = self.ns;
        self.ns = 0;
        self.nr = 0;
        self.dhr = Some(dhr);
        let (root, ckr) = kdf_rk(&self.root, &dh(&self.dhs_secret, &dhr)?);
        self.ckr = Some(ckr);
        let (secret, public) = x25519_keypair()?;
        let (root, cks) = kdf_rk(&root, &dh(&secret, &dhr)?);
        self.root = root;
        self.cks = Some(cks);
        self.dhs_secret = secret;
        self.dhs_public = public;
        Ok(())
    }

    /// Find the message key for an incoming header, moving the ratchet as needed.
    fn receiving_key(&mut self, dh_pub: [u8; 32], pn: u32, n: u32) -> Result<[u8; 32], NodeError> {
        if let Some(mk) = self.skipped.remove(&(dh_pub, n)) {
            return Ok(mk);
        }
        if self.dhr != Some(dh_pub) {
            self.skip(pn)?;
            self.dh_ratchet(dh_pub)?;
        }
        self.skip(n)?;
        let ck = self.ckr.ok_or(NodeError::DecryptionSignal)?;
        let (next, mk) = kdf_ck(&ck);
        self.ckr = Some(next);
        self.nr += 1;
        Ok(mk)
    }
}

fn aad<I: Address>(from: &I, to: &I, header: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&from.to_bytes()).bytes(&to.to_bytes()).raw(header);
    w.finish()
}

/// Sessions with peers, by identity bytes.
#[derive(Default)]
struct Sessions {
    map: Mutex<HashMap<Vec<u8>, Session>>,
}

/// Build the encryption and decryption functions. Both share their sessions.
pub(crate) fn handlers<I, P>() -> (EncryptionFn<I, P>, DecryptionFn<I, P>)
where
    I: Address + KeysTrait,
    P: Into<Vec<u8>> + TryFrom<Vec<u8>> + 'static,
{
    let sessions = Arc::new(Sessions::default());
    let enc_sessions = sessions.clone();

    let encrypt: EncryptionFn<I, P> = Box::new(move |from, to, payload| {
        let plain: Vec<u8> = payload.into();
        let mut map = enc_sessions
            .map
            .lock()
            .map_err(|_| NodeError::EncryptionSignal)?;
        let peer = to.to_bytes();
        if !map.contains_key(&peer) {
            let s = Session::alice(from, to).map_err(|_| NodeError::EncryptionSignal)?;
            map.insert(peer.clone(), s);
        }
        let s = map.get_mut(&peer).ok_or(NodeError::EncryptionSignal)?;
        // Always present: a session the peer started gets its sending chain when the first message is read.
        let cks = s.cks.ok_or(NodeError::NoSession)?;
        let (next, mk) = kdf_ck(&cks);
        s.cks = Some(next);

        let mut header = Writer::new();
        match s.init_ek {
            Some(ek) => header.u8(1).raw(&ek),
            None => header.u8(0),
        };
        header.raw(&s.dhs_public).u32(s.pn).u32(s.ns);
        s.ns += 1;
        let header = header.finish();

        let (key, nonce) = message_key_nonce(&mk);
        let mut out = header.clone();
        out.extend(aead_seal(&key, &nonce, &aad(from, to, &header), &plain));
        Ok(out)
    });

    let decrypt: DecryptionFn<I, P> = Box::new(move |from, to, bytes| {
        let err = NodeError::DecryptionSignal;
        let mut r = Reader::new(&bytes);
        let flags = r.u8().ok_or(err.clone())?;
        let ek = if flags & 1 == 1 {
            Some(r.array32().ok_or(err.clone())?)
        } else {
            None
        };
        let dh_pub = r.array32().ok_or(err.clone())?;
        let pn = r.u32().ok_or(err.clone())?;
        let n = r.u32().ok_or(err.clone())?;
        let header_len = bytes.len() - r.remaining();
        let sealed = r.rest();
        let header = &bytes[..header_len];

        let mut map = sessions.map.lock().map_err(|_| err.clone())?;
        let peer = from.to_bytes();
        // Work on a copy; only keep it when the message is authentic.
        let mut s = match (map.get(&peer), ek) {
            (Some(s), None) => s.clone(),
            (None, None) => return Err(NodeError::NoSession),
            (None, Some(ek)) => Session::bob(from, to, ek).map_err(|_| err.clone())?,
            (Some(s), Some(ek)) => {
                if s.peer_ek == Some(ek) {
                    s.clone()
                } else if s.started_by_us && !s.received_any {
                    // Both started at once. The lower identity's session wins.
                    if peer < to.to_bytes() {
                        Session::bob(from, to, ek).map_err(|_| err.clone())?
                    } else {
                        return Err(err);
                    }
                } else {
                    // Peer started over.
                    Session::bob(from, to, ek).map_err(|_| err.clone())?
                }
            }
        };
        let mk = s.receiving_key(dh_pub, pn, n)?;
        let (key, nonce) = message_key_nonce(&mk);
        let plain = aead_open(&key, &nonce, &aad(from, to, header), sealed).ok_or(err.clone())?;
        let payload = P::try_from(plain).map_err(|_| err.clone())?;
        s.received_any = true;
        if s.started_by_us {
            s.init_ek = None;
        }
        map.insert(peer, s);
        Ok(payload)
    });

    (encrypt, decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, PartialEq, Eq, Hash)]
    struct Id {
        n: u8,
        ik_pub: [u8; 32],
        spk_pub: [u8; 32],
        ik: Option<[u8; 32]>,
        spk: Option<[u8; 32]>,
    }
    impl Address for Id {
        fn to_bytes(&self) -> Vec<u8> {
            vec![self.n]
        }
        fn from_bytes(_: &[u8]) -> Option<Self> {
            None
        }
    }
    impl KeysTrait for Id {
        fn signal_identity_public(&self) -> [u8; 32] {
            self.ik_pub
        }
        fn signal_prekey_public(&self) -> [u8; 32] {
            self.spk_pub
        }
        fn signal_identity_secret(&self) -> Option<[u8; 32]> {
            self.ik
        }
        fn signal_prekey_secret(&self) -> Option<[u8; 32]> {
            self.spk
        }
    }

    struct Keys {
        n: u8,
        ik: ([u8; 32], [u8; 32]),
        spk: ([u8; 32], [u8; 32]),
    }
    impl Keys {
        fn new(n: u8) -> Self {
            Keys {
                n,
                ik: x25519_keypair().unwrap(),
                spk: x25519_keypair().unwrap(),
            }
        }
        /// This identity as seen from node `viewer`.
        fn seen_by(&self, viewer: u8) -> Id {
            let own = viewer == self.n;
            Id {
                n: self.n,
                ik_pub: self.ik.1,
                spk_pub: self.spk.1,
                ik: own.then_some(self.ik.0),
                spk: own.then_some(self.spk.0),
            }
        }
    }

    type Pair = (EncryptionFn<Id, Vec<u8>>, DecryptionFn<Id, Vec<u8>>);

    #[test]
    fn conversation_with_ratchet_loss_and_reorder() {
        let (ka, kb) = (Keys::new(1), Keys::new(2));
        let (a_a, b_a) = (ka.seen_by(1), kb.seen_by(1));
        let (a_b, b_b) = (ka.seen_by(2), kb.seen_by(2));
        let alice: Pair = handlers();
        let bob: Pair = handlers();

        let m1 = alice.0(&a_a, &b_a, b"one".to_vec()).unwrap();
        let m2 = alice.0(&a_a, &b_a, b"two".to_vec()).unwrap();
        let m3 = alice.0(&a_a, &b_a, b"three".to_vec()).unwrap();
        // m1 is lost, m3 arrives before m2.
        assert_eq!(bob.1(&a_b, &b_b, m3.clone()).unwrap(), b"three");
        assert_eq!(bob.1(&a_b, &b_b, m2).unwrap(), b"two");
        // Replaying a message is rejected (its key is gone).
        assert!(bob.1(&a_b, &b_b, m3).is_err());
        // The lost one still decrypts later.
        assert_eq!(bob.1(&a_b, &b_b, m1).unwrap(), b"one");

        // Bob answers, ratchet turns over a few times.
        for round in 0..4u8 {
            let r = bob.0(&b_b, &a_b, vec![round, 1]).unwrap();
            assert_eq!(alice.1(&b_a, &a_a, r).unwrap(), vec![round, 1]);
            let q = alice.0(&a_a, &b_a, vec![round, 2]).unwrap();
            assert_eq!(bob.1(&a_b, &b_b, q).unwrap(), vec![round, 2]);
        }
    }

    #[test]
    fn tampering_and_wrong_peer() {
        let (ka, kb, kc) = (Keys::new(1), Keys::new(2), Keys::new(3));
        let (a_a, b_a) = (ka.seen_by(1), kb.seen_by(1));
        let (a_b, b_b) = (ka.seen_by(2), kb.seen_by(2));
        let (a_c, c_c) = (ka.seen_by(3), kc.seen_by(3));
        let alice: Pair = handlers();
        let bob: Pair = handlers();
        let carol: Pair = handlers();
        let m = alice.0(&a_a, &b_a, b"secret".to_vec()).unwrap();
        let mut bad = m.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(bob.1(&a_b, &b_b, bad).is_err());
        assert!(carol.1(&a_c, &c_c, m.clone()).is_err());
        // The untouched one still works because failures don't change session state.
        assert_eq!(bob.1(&a_b, &b_b, m).unwrap(), b"secret");
    }

    #[test]
    fn simultaneous_start_converges() {
        let (ka, kb) = (Keys::new(1), Keys::new(2));
        let (a_a, b_a) = (ka.seen_by(1), kb.seen_by(1));
        let (a_b, b_b) = (ka.seen_by(2), kb.seen_by(2));
        let alice: Pair = handlers();
        let bob: Pair = handlers();
        let from_a = alice.0(&a_a, &b_a, b"a".to_vec()).unwrap();
        let from_b = bob.0(&b_b, &a_b, b"b".to_vec()).unwrap();
        // Identity 1 has the lower bytes: Alice's session wins, Bob's first message is lost.
        assert!(alice.1(&b_a, &a_a, from_b).is_err());
        assert_eq!(bob.1(&a_b, &b_b, from_a).unwrap(), b"a");
        let reply = bob.0(&b_b, &a_b, b"b again".to_vec()).unwrap();
        assert_eq!(alice.1(&b_a, &a_a, reply).unwrap(), b"b again");
    }
}
