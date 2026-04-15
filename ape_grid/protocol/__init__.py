"""
GridPlus Lattice1 protocol layer (Python port of gridplus-sdk).

Modules:
  - constants:      wire-level constants (request/response codes, sizes, curves)
  - encoding:       request/response packing, CRC, framing
  - secure_channel: ECDH + AES-256 encrypted channel with the device
  - pairing:        pairing-secret handshake that establishes the secure channel
  - transport:      HTTP transport to the CloudLogic relay (or direct)
  - client:         high-level LatticeClient orchestrating the above

All modules are scaffolded with signatures and constants but most method bodies
raise NotImplementedError. Fill them in incrementally using the TypeScript SDK
as reference: https://github.com/GridPlus/gridplus-sdk
"""
