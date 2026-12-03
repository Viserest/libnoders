//!
//! Premade "tls" encryption: X25519 key agreement, HKDF-SHA256 and ChaCha20-Poly1305.
//!
//! This is TLS-style, not the TLS wire protocol (that needs rustls and certificates).
//! Every identity carries an X25519 key. The shared secret between two peers comes from
//! combining the local identity's secret key with the other identity's public key, so
//! there is no handshake round trip: the "handshake" is both sides knowing each other's
//! public key (from the identity) and the derived key is cached per peer.
//!
//! Every packet is sealed with a fresh random nonce and the sender and receiver identities
//! are authenticated as associated data, so a packet can't be replayed in the other direction
//! or to another peer. There is no forward secrecy and no replay protection; use the signal
//! style encryption when you need those.
//!

use std::{collections::HashMap, sync::Mutex};

use crate::{
    Address, DecryptionFn, EncryptionFn, NodeError,
    crypto::{aead_open, aead_seal, hkdf, random_bytes, x25519},
    wire::Writer,
};

/// Identities which can be used with `encryption_tls`.
pub trait KeysTrait {
    /// X25519 public key of this identity.
    fn tls_public(&self) -> [u8; 32];
    /// X25519 secret key. Only return Some for the identity of the local node.
    fn tls_secret(&self) -> Option<[u8; 32]>;
}

#[derive(Default)]
struct Keys {
    /// (own public, peer public) -> session key
    cache: Mutex<HashMap<([u8; 32], [u8; 32]), [u8; 32]>>,
}

impl Keys {
    fn session_key<I: KeysTrait>(&self, a: &I, b: &I) -> Result<[u8; 32], NodeError> {
        let (secret, own, peer) = if let Some(s) = a.tls_secret() {
            (s, a.tls_public(), b.tls_public())
        } else if let Some(s) = b.tls_secret() {
            (s, b.tls_public(), a.tls_public())
        } else {
            return Err(NodeError::NoSession);
        };
        let mut cache = self.cache.lock().map_err(|_| NodeError::Crypto)?;
        if let Some(k) = cache.get(&(own, peer)) {
            return Ok(*k);
        }
        let dh = x25519(&secret, &peer);
        if dh == [0u8; 32] {
            return Err(NodeError::Crypto);
        }
        let (lo, hi) = if own <= peer {
            (own, peer)
        } else {
            (peer, own)
        };
        let mut info = lo.to_vec();
        info.extend_from_slice(&hi);
        let mut key = [0u8; 32];
        key.copy_from_slice(&hkdf(b"libnoders-tls-v1", &dh, &info, 32));
        cache.insert((own, peer), key);
        Ok(key)
    }
}

fn aad<I: Address>(from: &I, to: &I) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(&from.to_bytes()).bytes(&to.to_bytes());
    w.finish()
}

/// Build the encryption and decryption functions.
pub(crate) fn handlers<I, P>() -> (EncryptionFn<I, P>, DecryptionFn<I, P>)
where
    I: Address + KeysTrait,
    P: Into<Vec<u8>> + TryFrom<Vec<u8>> + 'static,
{
    let keys = std::sync::Arc::new(Keys::default());
    let enc_keys = keys.clone();
    let encrypt: EncryptionFn<I, P> = Box::new(move |from, to, payload| {
        let key = enc_keys
            .session_key(from, to)
            .map_err(|_| NodeError::EncryptionTls)?;
        let nonce: [u8; 12] = random_bytes(12)
            .map_err(|_| NodeError::EncryptionTls)?
            .try_into()
            .unwrap();
        let mut out = nonce.to_vec();
        out.extend(aead_seal(&key, &nonce, &aad(from, to), &payload.into()));
        Ok(out)
    });
    let decrypt: DecryptionFn<I, P> = Box::new(move |from, to, bytes| {
        if bytes.len() < 12 {
            return Err(NodeError::DecryptionTls);
        }
        let key = keys
            .session_key(from, to)
            .map_err(|_| NodeError::DecryptionTls)?;
        let (nonce, sealed) = bytes.split_at(12);
        let nonce: [u8; 12] = nonce.try_into().unwrap();
        let plain =
            aead_open(&key, &nonce, &aad(from, to), sealed).ok_or(NodeError::DecryptionTls)?;
        P::try_from(plain).map_err(|_| NodeError::DecryptionTls)
    });
    (encrypt, decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::x25519_keypair;

    #[derive(Clone, PartialEq, Eq, Hash)]
    struct Id {
        n: u8,
        public: [u8; 32],
        secret: Option<[u8; 32]>,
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
        fn tls_public(&self) -> [u8; 32] {
            self.public
        }
        fn tls_secret(&self) -> Option<[u8; 32]> {
            self.secret
        }
    }

    #[test]
    fn two_peers_talk_and_outsiders_cannot() {
        let (a_sk, a_pk) = x25519_keypair().unwrap();
        let (b_sk, b_pk) = x25519_keypair().unwrap();
        let (c_sk, c_pk) = x25519_keypair().unwrap();
        let view = |n, public, secret, own: u8| Id {
            n,
            public,
            secret: if n == own { Some(secret) } else { None },
        };
        // What node A sees.
        let (a_at_a, b_at_a) = (view(1, a_pk, a_sk, 1), view(2, b_pk, b_sk, 1));
        // What node B sees.
        let (a_at_b, b_at_b) = (view(1, a_pk, a_sk, 2), view(2, b_pk, b_sk, 2));
        let c_at_c = view(3, c_pk, c_sk, 3);

        let (enc_a, _dec_a) = handlers::<Id, Vec<u8>>();
        let (_enc_b, dec_b) = handlers::<Id, Vec<u8>>();
        let sealed = enc_a(&a_at_a, &b_at_a, b"secret".to_vec()).unwrap();
        assert_eq!(dec_b(&a_at_b, &b_at_b, sealed.clone()).unwrap(), b"secret");
        // Wrong direction is rejected because identities are authenticated.
        assert!(dec_b(&b_at_b, &a_at_b, sealed.clone()).is_err());
        // A third node can't open it.
        let (_e, dec_c) = handlers::<Id, Vec<u8>>();
        let a_at_c = view(1, a_pk, a_sk, 3);
        assert!(dec_c(&a_at_c, &c_at_c, sealed.clone()).is_err());
        // Tampering is detected.
        let mut bad = sealed;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(dec_b(&a_at_b, &b_at_b, bad).is_err());
    }
}
