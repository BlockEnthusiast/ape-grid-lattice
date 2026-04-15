# Changelog

All notable changes to this project will be documented in this file.

## [0.1.0] — Initial release

### Added

- Pure-Python port of the GridPlus Lattice1 wire protocol under
  `ape_grid/protocol/` — no Node.js bridge, no `gridplus-sdk` runtime
  dependency.
- Ape `AccountPlugin` registration: `AccountContainer` + `GridAccount`.
- CLI subcommands: `init`, `pair`, `add`, `list`, `delete`, `delete-all`,
  `sign-message`, `verify-message`.
- Verified signing surface (hardware-tested):
  - EIP-191 personal_sign
  - EIP-712 typed data
  - Legacy (EIP-155) transactions
  - EIP-1559 dynamic-fee transactions
- Multi-frame `extraData` support for generic-signing payloads up to
  ~3 KB.
- Cross-validation test suite: byte-for-byte parity against the JS
  reference (`crc-32`, `aes-js`, `elliptic`, `@ethereumjs/rlp`) for CRC,
  P-256 ECDH, AES-256-CBC, framing, encrypted payloads, generic-signing
  request encoding, DER signature parsing, and tx preimage construction
  (legacy, EIP-2930, EIP-1559, EIP-7702).
- Encrypted requests automatically retry on `INVALID_EPHEM_ID` (resync
  via reconnect) and `DEVICE_BUSY` (3-second sleep). Up to 2 retries.
- Persistent client app key stored as PKCS8 DER in `~/.ape/grid/app_key`
  with `0600` permissions.

### Known limitations

- Only SECP256K1 signing-response parsing is implemented (ED25519 /
  BLS12-381 raise `NotImplementedError`).
- Bitcoin signing is not implemented (`buildBitcoinTxRequest` /
  `parseBitcoinResponse` paths skipped).
- EIP-2930 / EIP-7702 transaction signing has parity test coverage but
  has not yet been verified on hardware.
