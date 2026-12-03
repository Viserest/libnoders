
# LibNodeRs

Peer to peer packet protocol library in Rust.

## Documentation

### Encryption/Decryption Handlers

You can provide a function for the encryption algorithm. Tls and X3DH/Double-Rachet (Signal Protocol-like) are premade functions (encryption_tls, encryption_signal). Both premade functions will handle the initialization handshakes. It uses from and to in combination with the node's peer info for storing keys.

The premade ones are built on `libnoders::crypto` (std only: SHA-256, HKDF, X25519, ChaCha20-Poly1305). 
- `encryption_tls` is TLS-style (static X25519 keys from the identity, no handshake round trip, no forward secrecy), not the TLS wire protocol. 
- `encryption_signal` keeps sessions in memory. The crypto is unaudited; review it before protecting anything real. The identity must implement `tls::KeysTrait` / `signal::KeysTrait` (public keys for peers, secret keys only for the local identity) and the payload must convert `Into<Vec<u8>>` and `TryFrom<Vec<u8>>`.

Default is tls. Pass-through (unencrypted) is possible if you create an encryption handler which only converts payload into bytes.

### Send/Receive Handlers

You provide a function for the transfer method. Internet over TCP is a premade function (handler_tcp). The node listens on its own identity's address.

Default is internet over tcp. Only-printing send/receive bytes is possible through the handler functions which only need Ok(()) on success. A custom receive function returns the bytes of one packet and returns `NodeError::Timeout` after a short wait when nothing arrived.

Flow of a send and receive:
```text
Payload -> Packet<Payload> -> Encrypt() -> Send() -> On Wire -> Receive() -> Decrypt() -> Packet<Payload> -> Payload.
```

### Node

```rust
let node = Node::<Identity, Payload>::new(identity)
    // Use the premade tls encryption algorithm includes decryption.
    .encryption_tls()
    // Use the premade signal encryption algorithm includes decryption.
    .encryption_signal()
    // Use your own encryption/decryption algorithm.
    .encryption(|from, to, payload| {
        // Encrypt payload using from and to.
        // With large payloads there will be chunking. I think the algorithm would encrypt each chunk separately just fine.
        Ok(Vec::<u8>::new())
    }, |from, to, bytes| {
        // Decrypt payload using from and to.
        let payload: Payload;
        Ok(payload)
    })
    // Use the premade tcp send handler. Identity must implement Into<(IpAddr, u16)>
    .handler_tcp()
    // Use your own send/receive handler.
    .handler(|from, to, bytes| {
        // Send packet using from and to.
        // Different physical mediums all transfer in this function. Just return if it was successfully transfer.
        Ok(())
    }, || {
        // Receive the bytes of one packet.
        Err(NodeError::Timeout)
    });
```

Identity must implement `Address` (turn the identity into bytes and back, it ends up in the packet header, so include everything a peer needs such as public keys). `Node::new_default(identity)` is the same as `.encryption_tls().handler_tcp()`.

Nodes keep track of a table like this if the Identity struct includes: Nickname, identity id, public ip, and private ip:

| Group   | Node Nickname | Identity | Public IP     | Private IP     |
| ------- | ------------- | -------- | ------------- | -------------- |
| Group 1 |               |          | 1.0.0.0:35000 | 10.1.0.0       |
|         | NodeA         | RcwUV    |               | 10.1.0.1:35000 |
|         | NodeB         | 47k5k    |               | 10.1.0.2:35000 |
|         | NodeC         | kvPjY    |               | 10.1.0.3:35000 |
|         | NodeD         | eAcrd    |               | 10.1.0.4:35000 |
|         | NodeE         | eZy0i    |               | 10.1.0.5:35000 |
| Group 2 |               |          | 2.0.0.0:35000 | 10.2.0.0       |
|         | NodeA         | R6hXi    |               | 10.1.0.1:35000 |
|         | NodeB         | fPLUc    |               | 10.1.0.2:35000 |
|         | NodeC         | usI7r    |               | 10.1.0.3:35000 |

#### Using node

```rust
// Create node with Identity 200.
let node = Node::<Identity, Payload>::new_default(Identity(200))
    // Answer requests. Return None to not answer.
    .on_request(|from, payload| Some(payload));
// Start a new thread to listen for incoming packets (uses std threads).
node.start()?;
// Send "ok" to Identity 230 and wait for its answer.
match node.send(&Identity(230), Payload("ok")) {
    Ok(res) => println!("From: {}, Payload: {}", res.from, res.payload),
    Err(e) => println!("Error while sending: {e}"),
}
// Or send without waiting for an answer.
node.notify(&Identity(230), Payload("fyi"))?;
```

### Packets

Packets wrap Payload for transmission. They handle from, to, max_hops, checksums, etc. The packet layout has its own version (`PACKET_VERSION`); the wire format is documented in `src/packet.rs`. A packet for another node is forwarded (hops are counted down) without decrypting it.

You can handle your own versioning using payload versions inside of a main payload enum.

Example:
```rust
struct PayloadV1 {}
struct PayloadV2 {}
struct PayloadV3 {}

enum Payload {
    V1(PayloadV1),
    V2(PayloadV2),
    V3(PayloadV3),
}
```

## Project Tree

```text
src/
  lib.rs        Address trait, handler types, NodeError.
  node.rs       Node builder; peer information; send/notify/on_request; listener thread; hop forwarding.
  packet.rs     Packet = header (version, kind, id, hops, from, to) + encrypted payload + CRC-32.
  wire.rs       Binary reader/writer for the wire format and for payloads.
  tls.rs        Premade tls-style encryption (X25519 + ChaCha20-Poly1305).
  signal.rs     Premade Signal-style sessions (X3DH-like + Double Ratchet).
  tcp.rs        Premade internet transport over TCP.
  crypto.rs     Pure-Rust cryptographic functions (std only).
tests/
  node.rs       Node behaviour over an in-memory transport.
examples/
  cluster/
                Example of a server cluster which kindof works like a mesh network.
  mesh-net/
                Example of a mesh network where some nodes can be contacted through hops. (NodeA -> NodeB -> NodeC so NodeA wants to contact NodeC so it sends to NodeB).
  webrtc/
                Example of a webrtc network which works like a peer-to-peer game. The rules of the payload are very strict.
  signal-less/
                Signal protocol concepts (X3DH, Double Ratchet) but it doesn't use a server. Note: Both nodes must be online for a message to send.
```

Run an example with `cargo run -p cluster` (or `mesh-net`, `webrtc`, `signal-less`), the tests with `cargo test`.

## Revision History

```text
0.1.0 (2026/11/00)  .
```

Versions follow this:
`[MAJOR.MINOR.PATCH]`

`MAJOR`: Idk.
`MINOR`: Code interface change.
`PATCH`: Quick fixes or additions.

## License

Code is released under GNU General Public License, version 2 unless stated otherwise.
