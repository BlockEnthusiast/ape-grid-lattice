"""
Smoke test sign_transaction against a paired Grid device.

Run:
    python scripts/test_sign_tx.py <alias> [legacy|1559]

Builds a tiny tx (no broadcast), signs on device, locally recovers the sender,
asserts it matches the saved address.
"""

import sys

from ape import accounts
from eth_account import Account
from eth_account._utils.legacy_transactions import (
    serializable_unsigned_transaction_from_dict,
)
from eth_account.typed_transactions import TypedTransaction


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: test_sign_tx.py <alias> [legacy|1559]")
    alias = sys.argv[1]
    kind = sys.argv[2] if len(sys.argv) > 2 else "1559"

    acct = accounts.load(alias)
    print(f"Account: {alias} -> {acct.address}")

    if kind == "legacy":
        tx = {
            "to": acct.address,
            "value": 0,
            "gas": 21000,
            "gasPrice": 1_000_000_000,
            "nonce": 0,
            "chainId": 1,
            "data": b"",
        }
    else:
        tx = {
            "type": 2,
            "to": acct.address,
            "value": 0,
            "gas": 21000,
            "maxFeePerGas": 2_000_000_000,
            "maxPriorityFeePerGas": 1_000_000_000,
            "nonce": 0,
            "chainId": 1,
            "data": b"",
            "accessList": [],
        }

    print(f"Submitting {kind} tx — confirm on device…")

    # Use the lower-level GridDeviceClient to bypass ape's transaction wrapping
    from ape_grid.client import GridDeviceClient
    from ape_grid.hdpath import HDAccountPath

    grid_acct = next(a for a in accounts if a.alias == alias)
    client = GridDeviceClient(grid_acct.hdpath)
    v, r, s = client.sign_transaction(tx)
    print(f"v={v} r=0x{r.hex()} s=0x{s.hex()}")

    # Recover sender via eth_account by re-encoding with the device's signature
    r_int = int.from_bytes(r, "big")
    s_int = int.from_bytes(s, "big")
    if kind == "legacy":
        import rlp
        from eth_account._utils.legacy_transactions import (
            encode_transaction,
        )
        unsigned = serializable_unsigned_transaction_from_dict(tx)
        signed_bytes = encode_transaction(unsigned, vrs=(v, r_int, s_int))
    else:
        signed_dict = {**tx, "v": v, "r": r_int, "s": s_int}
        typed = TypedTransaction.from_dict(signed_dict)
        signed_bytes = bytes(typed.encode())

    recovered = Account.recover_transaction(signed_bytes)
    print(f"Recovered: {recovered}")
    assert recovered.lower() == acct.address.lower(), "recovered != saved"
    print("OK — recovered sender matches saved address.")


if __name__ == "__main__":
    main()
