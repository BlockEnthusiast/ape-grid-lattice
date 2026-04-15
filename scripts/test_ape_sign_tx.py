"""
End-to-end smoke test for sign_transaction through Ape's normal flow.

Builds an unsigned TransactionAPI via ape_ethereum, asks the saved Grid
account to sign it (which exercises accounts.py's TransactionAPI -> dict
conversion that we just fixed), recovers the sender locally, and asserts
it matches the saved address.

Run:
    .venv/bin/python scripts/test_ape_sign_tx.py <alias> [legacy|1559]

No network is touched; the signed bytes never leave the script.
"""

import sys

from ape import accounts, networks
from eth_account import Account


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: test_ape_sign_tx.py <alias> [legacy|1559]")
    alias = sys.argv[1]
    kind = sys.argv[2] if len(sys.argv) > 2 else "1559"

    acct = accounts.load(alias)
    print(f"Account: {alias} -> {acct.address}")

    eth = networks.ethereum
    common = dict(
        sender=acct.address,
        receiver=acct.address,
        value=0,
        gas_limit=21000,
        nonce=0,
        chain_id=1,
        data=b"",
    )
    if kind == "legacy":
        txn = eth.create_transaction(type=0, gas_price=1_000_000_000, **common)
    else:
        txn = eth.create_transaction(
            type=2,
            max_fee=2_000_000_000,
            max_priority_fee=1_000_000_000,
            **common,
        )

    print(f"Submitting {kind} tx through ape's signing flow — confirm on device…")
    signed = acct.sign_transaction(txn)
    if signed is None:
        sys.exit("Signing failed or rejected.")

    sig = signed.signature
    print(f"v={sig.v} r=0x{sig.r.hex()} s=0x{sig.s.hex()}")

    # Recover via eth_account using the unsigned-bytes preimage from our helper
    from ape_grid.client import build_tx_preimage
    from ape_grid.protocol.encoding import recover_y_parity
    from eth_utils import keccak

    tx_dict = {
        "to": bytes.fromhex(acct.address[2:]),
        "value": 0,
        "gas": 21000,
        "nonce": 0,
        "chainId": 1,
        "data": b"",
    }
    if kind == "legacy":
        tx_dict["gasPrice"] = 1_000_000_000
    else:
        tx_dict["type"] = 2
        tx_dict["maxFeePerGas"] = 2_000_000_000
        tx_dict["maxPriorityFeePerGas"] = 1_000_000_000
        tx_dict["accessList"] = []

    preimage, _ = build_tx_preimage(tx_dict)
    digest = keccak(preimage)
    # We can't recover an address from v/r/s + digest without the pubkey here,
    # so just reuse eth_account.recover by re-encoding with the signature.
    if kind == "legacy":
        from eth_account._utils.legacy_transactions import (
            encode_transaction,
            serializable_unsigned_transaction_from_dict,
        )
        unsigned = serializable_unsigned_transaction_from_dict(tx_dict)
        signed_bytes = encode_transaction(
            unsigned,
            vrs=(sig.v, int.from_bytes(sig.r, "big"), int.from_bytes(sig.s, "big")),
        )
    else:
        from eth_account.typed_transactions import TypedTransaction

        signed_dict = {
            **tx_dict,
            "v": sig.v,
            "r": int.from_bytes(sig.r, "big"),
            "s": int.from_bytes(sig.s, "big"),
        }
        signed_bytes = bytes(TypedTransaction.from_dict(signed_dict).encode())

    recovered = Account.recover_transaction(signed_bytes)
    print(f"Recovered: {recovered}")
    assert recovered.lower() == acct.address.lower(), "recovered != saved"
    print("OK — full Ape sign_transaction flow verified.")


if __name__ == "__main__":
    main()
