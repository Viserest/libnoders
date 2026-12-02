
# LibNodeRs

Peer to peer packet protocol library in Rust.

## Documentation

### Encryption/Decryption Handlers

You can provide a function for the encryption algorithm. Tls and X3DH/Double-Rachet (Signal Protocol-like) are premade functions (encryption_tls, encryption_signal). Both premade functions will handle the initialization handshakes. It uses from and to in combination with the node's peer info for storing keys.

Default is tls. Pass-through (unencrypted) is possible if you create an encryption handler which only converts payload into bytes.

### Send/Receive Handlers

You provide a function for the transfer method. Internet over TCP is a premade function (send_tcp). The identity type must implement TryInto<(IpAddr, u16)> for the internet address.

Default is internet over tcp. Only-printing send/receive bytes is possible through the handler functions which only need Ok(()) on sucess.

[Packet] -> Encrypt -> Send -> [On Wire] -> Receive -> Decrypt -> [Packet].

```rust
let node = Node::<Identity, Payload>::new()
    // Use the premade tls encryption algorithm includes decryption.
    .encryption_tls()
    // Use the premade signal encryption algorithm includes decryption.
    .encryption_signal()
    // Use your own encryption algorithm.
    .encrypt(|from, to, payload| {
        // Encrypt payload as a vector of bytes.
        // With large payloads there will be chunking. I think the algorithm would encrypt each chunk separately just fine.
        Ok(Vec::<u8>::new())
    })
    .decrypt(|from, to, bytes| {
        let payload: Payload;
        Ok(payload)
    })
    // Use the premade tcp send handler. Identity needs to be able to convert into an ip address and port.
    .send_tcp()
    // Use your own send handler.
    .send(|from, to, bytes| {
        // Transfer using from and to.
        // Different physical mediums all transfer in this function. Just return if it was successfully transfer.
        Ok(())
    })
    // Use the premade tcp receive handler. Identity needs to be able to be built by an ip address and port.
    .receive_tcp()
    // Use your own receive handler.
    .receive(|bytes: Vec<u8>| {
        let from: Identity;
        let to: Identity;
        let new_bytes: Vec<u8>;
        Ok((from, to, new_bytes))
    });
```

### Node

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

Node A snapshot:
```rust
enum IdentityType {
    // Ip address and port
    Internet(u32, u16),
    // Frequency and bandwidth
    Radio(u64, u64),
    // Theta, azimuth
    Mirror(f64, f64),
}

struct Identity {
    id: String::from("RcwUV"),
    name: String::from("Group1:NodeA"),
    // Listening at this
    // For private use "[PRIVATE SUBNET]:[PORT]". For public use "0.0.0.0:[PORT]"
    listener: IdentityType, // "0.0.0.0:35000"
}

// Config of the current node.
struct Config {
    id: Identity("RcwUV", "Group1:NodeA", IdentityType("10.1.0.1:35000")),
    // Advertising at this
    advertise: IdentityType("0.0.0.0:35000"),
    // Nodes to contact on start.
    join: Vec<Identity>,
    roles: Vec<String>,
    max_peers: usize,
    gossip_interval: Duration,
    peer_timeout: Duration,
}

// List of known nodes. This only shows Group1:NodeB.
struct Peer {
    // Node A will use this information to contact Node B.
    id: Identity("47k5k", "Group1:NodeB", IdentityType("10.1.0.2:35000")),
    last_seen: u64,
}

// Node information.
struct Node {
  config: Config,
  peers: Mutex<HashMap<Identity, Peer>>,
  // The socket the node is listening on.
  local: Mutex<Option<SocketAddr>>,
  // Threads running this node.
  threads: Mutex<Vec<JoinHandle<()>>>,
}
```

## Project Tree

```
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

```
0.1.0 (2026/11/00)  .
```

Versions follow this:
`[MAJOR.MINOR.PATCH]`

`MAJOR`: Idk.
`MINOR`: Code interface change.
`PATCH`: Quick fixes or additions.

## License

Code is released under GNU General Public License, version 2 unless stated otherwise.
