# ape-grid

A plugin for the [Ape Framework](https://github.com/ApeWorX/ape) that integrates
with GridPlus Lattice1 hardware wallets to load accounts, sign messages, sign
EIP-712 typed data, and sign transactions.

> **This is a derivative work.** GridPlus does not publish a Python SDK, so
> the Lattice1 wire protocol under [ape_grid/protocol/](ape_grid/protocol/)
> was directly ported from GridPlus's MIT-licensed TypeScript SDK
> ([gridplus-sdk](https://github.com/GridPlus/gridplus-sdk)) — module by
> module, with each Python file documenting which TS source files it mirrors.
> No `gridplus-sdk` runtime dependency or Node.js bridge is involved at
> install/run time, but the algorithms, byte layouts, and constants all come
> from upstream. Cross-validated byte-for-byte against the TS reference via
> a fixture-based test suite — see [How the protocol was ported](#how-the-protocol-was-ported)
> below. Upstream credit is preserved in [LICENSE](LICENSE).

The plugin follows the structure of [ape-ledger](https://github.com/ApeWorX/ape-ledger)
and the [ApeWorX plugin contribution guidelines](https://docs.apeworx.io/ape/stable/userguides/developing_plugins.html).

## Dependencies

- python >= 3.10
- eth-ape >= 0.8
- `cryptography`, `requests`, `eth_keys` / `coincurve` (installed automatically)

## Installation

```bash
git clone <this repo>
cd ape_grid_plugin
pip install -e ".[dev]"
```

## Setup (one-time pairing)

```bash
ape grid init <device-id>      # 6-char id printed on the Lattice screen
ape grid pair                  # connect handshake, then enter the 8-char code
                               # the Lattice displays (input is masked)
ape grid add my-acct           # browse first 5 addresses on the device, pick one
```

Account/device data is stored under `~/.ape/grid/` (or `$APE_GRID_DATA_DIR`),
not in the repo.

## How the protocol was ported

There is no official Python SDK for the Lattice1 — GridPlus ships only the
TypeScript [gridplus-sdk](https://github.com/GridPlus/gridplus-sdk). Rather
than spawn a Node subprocess as a bridge, this plugin reimplements the
Lattice1 wire protocol in pure Python under [ape_grid/protocol/](ape_grid/protocol/).

The port follows the TypeScript source layer-by-layer:

| Python module                                                    | TypeScript reference                                       |
| ---                                                              | ---                                                        |
| [constants.py](ape_grid/protocol/constants.py)                   | `packages/types/src/protocol.ts`                           |
| [secure_channel.py](ape_grid/protocol/secure_channel.py)         | `util.ts` (AES-256-CBC, ECDH, DER signing)                 |
| [encoding.py](ape_grid/protocol/encoding.py)                     | `protocol/secureMessages.ts`, `functions/getAddresses.ts`, `genericSigning.ts`, `functions/sign.ts` |
| [pairing.py](ape_grid/protocol/pairing.py)                       | `functions/connect.ts`, `functions/pair.ts`                |
| [transport.py](ape_grid/protocol/transport.py)                   | `api/rest.ts` (CloudLogic relay HTTPS)                     |
| [client.py](ape_grid/protocol/client.py)                         | `client.ts` (high-level orchestration)                     |
| [firmware.py](ape_grid/protocol/firmware.py)                     | `constants.ts` (firmware-version constant table, ≥0.15.0)  |

Crypto primitives map directly to Python equivalents:

- **P-256 / ECDH / ECDSA** — `cryptography.hazmat.primitives.asymmetric.ec`
  (the device's persistent and ephemeral keypairs are P-256, not secp256k1)
- **AES-256-CBC with static IV `"mysecretpassword"`** — `cryptography` cipher
  (a static IV is safe here because the AES key is freshly ECDH-derived per
  message)
- **secp256k1 ECDSA recovery** for the *signed payload* — `eth_keys` /
  `coincurve`
- **CRC32** for frame checksums — `zlib.crc32`
- **Keccak-256 / SHA-256** — `eth_utils.keccak`, `hashlib.sha256`

### Why a parity-fixture test suite

Hardware-wallet protocols are full of small bytewise traps — wrong endianness
on one field, an off-by-one in a length prefix, the wrong AES mode, signing the
wrong preimage. Any of these silently produce signatures that look fine but
mean nothing on chain.

To catch those without needing a Lattice plugged in, the test suite contains
a JS fixture generator at [tests/fixtures/generate.js](tests/fixtures/generate.js)
that mirrors the gridplus-sdk algorithms using the *exact same* npm libraries
the SDK depends on (`crc-32`, `aes-js`, `elliptic`, `@ethereumjs/rlp`). It
emits [fixtures.json](tests/fixtures/fixtures.json) with deterministic inputs
and reference-output bytes; the Python tests then build the same outputs from
the Python port and assert byte-for-byte equality.

If a future change to the Python code ever produces different bytes than the
JS reference, the test fails immediately — long before that bug would manifest
as a mysterious signature error against real hardware.

## Verified signing surface

All three paths verified end-to-end on real hardware:

| Type                         | API                                            | How to verify                                       |
| ---                          | ---                                            | ---                                                 |
| EIP-191 personal_sign        | `account.sign_message("hello")`                | `ape grid sign-message my-acct "hello"`             |
| EIP-712 typed data           | `account.sign_message(encode_typed_data(...))` | `python scripts/test_typed_data.py my-acct`         |
| Legacy (EIP-155) transaction | `account.sign_transaction({...})`              | `python scripts/test_sign_tx.py my-acct legacy`     |
| EIP-1559 dynamic-fee tx      | `account.sign_transaction({"type": 2, ...})`   | `python scripts/test_sign_tx.py my-acct 1559`       |

Each test script signs locally and recovers the sender to confirm the device
signature matches the saved address. **No transaction is ever broadcast.**

Once paired, accounts work like any other Ape account:

```python
from ape import accounts

acct = accounts.load("my-acct")
sig = acct.sign_message("hello world")
```

## CLI reference

```bash
ape grid init <device-id>            # save device id
ape grid pair [--secret CODE]        # connect + pair (prompts for code)
ape grid add <alias> [--hd-path ...] # browse + save an account
ape grid list                        # show saved accounts
ape grid delete <alias>
ape grid delete-all
ape grid sign-message <alias> <msg>
ape grid verify-message <msg> <sig>
```

## Development

```bash
pip install -e ".[dev]"
pytest                                # 25 tests, all hardware-free
```

The test suite includes:

- **Protocol parity** ([tests/test_protocol_parity.py](tests/test_protocol_parity.py))
  — CRC32, P-256 ECDH, AES-256-CBC, framing, encrypted payload encoding,
  `get_addresses` payload, generic-signing request encoding, DER signature
  parsing, sign envelope. Each assertion compares Python output to bytes
  produced by the same npm libraries gridplus-sdk uses (`crc-32`, `aes-js`,
  `elliptic`, `@ethereumjs/rlp`).
- **Tx preimage parity** ([tests/test_tx_preimage_parity.py](tests/test_tx_preimage_parity.py))
  — legacy + EIP-1559 unsigned tx bytes vs. `@ethereumjs/rlp`.
- **Unit tests** for HD path handling and account container.

To regenerate the JS reference fixtures (only needed if you change
[generate.js](tests/fixtures/generate.js)):

```bash
cd tests/fixtures && npm install && node generate.js
```

## Reliability

- Encrypted requests automatically retry on `INVALID_EPHEM_ID` (resync via
  `connect`) and `DEVICE_BUSY` (3-second sleep). Up to 2 retries.
- The persistent client app key is stored as PKCS8 DER in
  `~/.ape/grid/app_key` with `0600` permissions.

## Known gaps

- Multi-frame `extraData` for signing payloads larger than ~1.5 KB is not yet
  implemented — payloads exceeding the firmware's `baseDataSz` will raise
  unless they're large enough to trigger the prehash path (~3 KB+).
- Only SECP256K1 signing-response parsing is implemented (ED25519 / BLS12-381
  raise `NotImplementedError`).
- `sign_transaction` currently supports legacy and EIP-1559; EIP-2930 and
  EIP-7702 typed transactions should work via the same code path but are
  untested.
