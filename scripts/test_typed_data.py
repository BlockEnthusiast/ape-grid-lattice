"""
Quick EIP-712 smoke test against a paired Grid device.

Run:
    python scripts/test_typed_data.py <alias>

Builds a tiny EIP-712 message, asks the Grid device to sign it via the
GridAccount path, then recovers the signer locally and asserts it matches
the saved address.
"""

import sys

from ape import accounts
from eth_account import Account
from eth_account.messages import encode_typed_data


TYPED_DATA = {
    "types": {
        "EIP712Domain": [
            {"name": "name", "type": "string"},
            {"name": "version", "type": "string"},
            {"name": "chainId", "type": "uint256"},
        ],
        "Mail": [
            {"name": "from", "type": "string"},
            {"name": "to", "type": "string"},
            {"name": "contents", "type": "string"},
        ],
    },
    "primaryType": "Mail",
    "domain": {"name": "ape-grid test", "version": "1", "chainId": 1},
    "message": {"from": "Alice", "to": "Bob", "contents": "Hello, Bob!"},
}


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: test_typed_data.py <alias>")
    alias = sys.argv[1]

    account = accounts.load(alias)
    print(f"Account: {alias} -> {account.address}")

    signable = encode_typed_data(full_message=TYPED_DATA)
    print("Submitting EIP-712 to device — confirm on screen…")
    sig = account.sign_message(signable)
    if sig is None:
        sys.exit("Signing failed or rejected.")

    print(f"Signature: v={sig.v} r=0x{sig.r.hex()} s=0x{sig.s.hex()}")

    recovered = Account.recover_message(signable, vrs=(sig.v, int.from_bytes(sig.r, 'big'), int.from_bytes(sig.s, 'big')))
    print(f"Recovered: {recovered}")
    assert recovered.lower() == account.address.lower(), "recovered != saved"
    print("OK — recovered signer matches saved address.")


if __name__ == "__main__":
    main()
