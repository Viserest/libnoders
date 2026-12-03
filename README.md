
# LibNodeRs

Peer to peer packet protocol library in Rust.

## Documentation

### Encryption/Decryption Handlers

You can provide a function for the encryption algorithm. Tls and X3DH/Double-Rachet (Signal Protocol-like) are premade functions (encryption_tls, encryption_signal). Both premade functions will handle the initialization handshakes. It uses from and to in combination with the node's peer info for storing keys.

Default is tls. Pass-through (unencrypted) is possible if you create an encryption handler which only converts payload into bytes.

### Send/Receive Handlers

You provide a function for the transfer method. Internet over TCP is a premade function (handler_tcp).

Default is internet over tcp. Only-printing send/receive bytes is possible through the handler functions which only need Ok(()) on success.

Flow of a send and receive:
```text
Payload -> Packet<Payload> -> Encrypt() -> Send() -> On Wire -> Receive() -> Decrypt() -> Packet<Payload> -> Payload.
```

### Node

```rust
let node = Node::<Identity, Payload>::new()
    // Use the premade tls encryption algorithm includes decryption.
    .encryption_tls()
    // Use the premade signal encryption algorithm includes decryption.
    .encryption_signal()
    // Use your own encryption/decryption algorithm.
    .encryption(|| {
        // Encrypt payload using from and to.
        // With large payloads there will be chunking. I think the algorithm would encrypt each chunk separately just fine.
        Ok(())
    }, || {
        // Decrypt payload using from and to.
        Ok(())
    })
    // Use the premade tcp send handler. Identity must implement Into<(IpAddr, u16)>
    .handler_tcp()
    // Use your own send/receive handler.
    .handler(|| {
        // Send packet using from and to.
        // Different physical mediums all transfer in this function. Just return if it was successfully transfer.
        Ok(())
    }, || {
        // Receive packet using from and to.
        Ok(())
    });
```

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
let node = Node::<Identity, Payload>::new(Identity(200))
    .(...)
    .(...);
// Start a tokio task (if tokio feature is enabled) or a new thread to listen for incoming requests.
node.start();
// Send "ok" to Identity 230.
if node
    .send(Identity(230), Payload("ok"))
    .and_then(|res| {
        println!("From: {}, Payload: {}", res.from, res.payload);
    })
    .is_ok() {
        println!("Error while sending.");
    }
```

### Packets

Packets wrap Payload for transmission. They handle from, to, max_hops, checksums, etc.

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
crates/
  node/
                Node config; Peer information.
  packets/
                Packet = version + instructions; Instruction = timestamp, from, to, ttl, CRC-32, payload; split_for_hops().
  protocol/
                Different implementations of send/receive protocols. TLS, Signal-style sessions (X3DH-like + Double Ratchet); TCP, I2P-style next-hop routing; safety numbers.
  crypto/
                Pure-Rust cryptographic functions.
  proc_macros/
                Handle structure versioning.
examples/
  cluster/
                Example of a server cluster which kindof works like a mesh network.
  mesh_net/
                Example of a mesh network where some nodes can be contacted through hops. (NodeA -> NodeB -> NodeC so NodeA wants to contact NodeC so it sends to NodeB).
  webrtc/
                Example of a webrtc network which works like a peer-to-peer game. The rules of the payload are very strict.
  signal-less/
                Signal protocol concepts (X3DH, Double Ratchet) but it doesn't use a server. Note: Both nodes must be online for a message to send.
```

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
