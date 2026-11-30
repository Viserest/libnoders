
# LibNodeRs

Peer to peer packet protocol library in Rust.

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
