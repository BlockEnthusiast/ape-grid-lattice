"""
Hardware smoke test for multi-frame generic signing.

Builds a 2200-byte EIP-712-style payload (exceeds baseDataSz=1519, fits within
baseDataSz + 1*extraDataFrameSz=3019), signs it via the GridDeviceClient's
sign_typed_data path, then locally recovers the signer to verify.

Confirms the chained `EXTRA_DATA` follow-up frames are accepted by the device.

Run:
    .venv/bin/python scripts/test_multiframe.py <alias>
"""

import sys

from ape import accounts
from eth_keys import keys
from eth_utils import keccak


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: test_multiframe.py <alias>")
    alias = sys.argv[1]

    acct = accounts.load(alias)
    print(f"Account: {alias} -> {acct.address}")

    # Build a 2200-byte preimage (deterministic). The plugin will split it
    # across 1 base frame (1519 bytes) + 1 extra frame (681 bytes).
    domain_hash = keccak(b"big-domain")
    message_hash = keccak(b"big-message" + b"\x00" * 2156)  # padding to bulk it up
    preimage = b"\x19\x01" + domain_hash + message_hash
    # Stretch to exactly 2200 bytes
    preimage = (preimage + b"\x42" * 2200)[:2200]

    print(f"Preimage size: {len(preimage)} bytes (forces multi-frame)")
    print("Submitting — confirm on device…")

    # Use GridDeviceClient directly to bypass eth_account encoding constraints.
    from ape_grid.client import get_device

    grid_acct = next(a for a in accounts if a.alias == alias)
    client = get_device(grid_acct.hdpath)
    # sign_typed_data expects 32-byte domain + 32-byte message; we want raw
    # bytes, so call sign_message instead which keccak-prefixes by length.
    # Easiest: drop into the lower-level client.sign_generic.
    from ape_grid.protocol.constants import (
        LatticeSignCurve,
        LatticeSignEncoding,
        LatticeSignHash,
    )
    from ape_grid.protocol.encoding import recover_y_parity

    resp = client._client.sign_generic(
        signer_path=client._indices,
        payload=preimage,
        curve=LatticeSignCurve.SECP256K1,
        hash_type=LatticeSignHash.KECCAK256,
        encoding_type=LatticeSignEncoding.NONE,
    )

    digest = resp.digest or keccak(preimage)
    y = recover_y_parity(digest, resp.r, resp.s, resp.pubkey)
    sig = keys.Signature(vrs=(y, int.from_bytes(resp.r, "big"), int.from_bytes(resp.s, "big")))
    recovered = sig.recover_public_key_from_msg_hash(digest).to_checksum_address()

    print(f"Recovered: {recovered}")
    assert recovered.lower() == acct.address.lower(), "recovered != saved"
    print("OK — multi-frame generic signing verified end-to-end.")


if __name__ == "__main__":
    main()
