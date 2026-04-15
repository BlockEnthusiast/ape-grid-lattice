"""
Hardware test for clear-signing (calldata decoder).

Builds an unsigned ERC-20 `transfer(address,uint256)` tx, attaches the matching
ABI decoder, and submits to the device. The Lattice should display:

    transfer(0x000…dead, 1000000)

instead of raw hex calldata. Confirm on screen, then we recover the signer
locally to verify.

Run:
    .venv/bin/python scripts/test_clear_sign.py <alias>

No tx is broadcast; signed bytes never leave this script.
"""

import sys

from ape import accounts
from eth_account import Account
from eth_account.typed_transactions import TypedTransaction


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: test_clear_sign.py <alias>")
    alias = sys.argv[1]

    acct = accounts.load(alias)
    print(f"Account: {alias} -> {acct.address}")

    # ERC-20 transfer calldata: transfer(0x000…dead, 1_000_000)
    selector = bytes.fromhex("a9059cbb")  # keccak("transfer(address,uint256)")[0:4]
    recipient = bytes(11) + bytes.fromhex("000000000000000000000000000000000000dead")
    amount = (1_000_000).to_bytes(32, "big")
    calldata = selector + recipient + amount

    tx = {
        "type": 2,
        "to": bytes.fromhex("a0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"),  # USDC mainnet
        "value": 0,
        "gas": 100_000,
        "maxFeePerGas": 30_000_000_000,
        "maxPriorityFeePerGas": 1_000_000_000,
        "nonce": 0,
        "chainId": 1,
        "data": calldata,
        "accessList": [],
    }

    print("Submitting tx WITH ABI decoder — device should display:")
    print("    transfer(0x…dead, 1000000)")
    print("instead of raw hex calldata. Confirm on the Lattice…")

    from ape_grid.client import get_device

    grid_acct = next(a for a in accounts if a.alias == alias)
    client = get_device(grid_acct.hdpath)
    v, r, s = client.sign_transaction(tx, abi="transfer(address,uint256)")
    print(f"v={v} r=0x{r.hex()} s=0x{s.hex()}")

    # Verify the signature recovers to our address
    signed_dict = {
        **tx,
        "v": v,
        "r": int.from_bytes(r, "big"),
        "s": int.from_bytes(s, "big"),
    }
    signed_bytes = bytes(TypedTransaction.from_dict(signed_dict).encode())
    recovered = Account.recover_transaction(signed_bytes)
    print(f"Recovered signer: {recovered}")
    assert recovered.lower() == acct.address.lower(), "recovered != saved"
    print("OK — clear-sign verified end-to-end.")


if __name__ == "__main__":
    main()
