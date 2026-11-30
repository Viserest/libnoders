Make a rust lang library crate which is a peer-to-peer packet protocol.

Restrictions
- Packets use a binary wire format.
- Packets store a payload which are all different types.
- Packets and payload must have a version. (Rust proc macro builds this from macro fields)

config
  identity type
  payload type
  encryption (default is tls)
  transfer medium (default is internet)
