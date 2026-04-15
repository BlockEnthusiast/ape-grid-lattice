"""
Parity test for transaction preimage construction.

Asserts that the bytes our Python `build_tx_preimage` produces for legacy and
EIP-1559 unsigned transactions match the reference RLP output from
@ethereumjs/rlp (the same library family the gridplus-sdk relies on).

If this test fails, the device would sign a different hash than we expect.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ape_grid.client import build_tx_preimage


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "fixtures.json"


@pytest.fixture(scope="module")
def fx():
    if not FIXTURE_PATH.exists():
        pytest.skip("fixtures.json missing")
    return json.loads(FIXTURE_PATH.read_text())


def test_legacy_preimage_matches_js(fx):
    txn = {
        "to": bytes.fromhex(fx["tx_to"][2:]),
        "value": 0,
        "gas": 21000,
        "gasPrice": 1_000_000_000,
        "nonce": 0,
        "chainId": 1,
        "data": b"",
    }
    preimage, is_typed = build_tx_preimage(txn)
    assert is_typed is False
    assert preimage.hex() == fx["legacy_preimage_hex"]


def test_eip2930_preimage_matches_js(fx):
    txn = {
        "type": 1,
        "to": bytes.fromhex(fx["tx_to"][2:]),
        "value": 0,
        "gas": 21000,
        "gasPrice": 1_000_000_000,
        "nonce": 0,
        "chainId": 1,
        "data": b"",
        "accessList": [
            {
                "address": fx["acl_address"],
                "storageKeys": [
                    "0x" + "00" * 32,
                    "0x" + "00" * 31 + "01",
                ],
            }
        ],
    }
    preimage, is_typed = build_tx_preimage(txn)
    assert is_typed is True
    assert preimage.hex() == fx["acl_2930_preimage_hex"]


def test_eip7702_preimage_matches_js(fx):
    txn = {
        "type": 4,
        "to": bytes(20),
        "value": 0,
        "gas": 21000,
        "maxFeePerGas": 2_000_000_000,
        "maxPriorityFeePerGas": 1_000_000_000,
        "nonce": 0,
        "chainId": 1,
        "data": b"",
        "accessList": [],
        "authorizationList": [
            {
                "chainId": 1,
                "address": fx["set_code_auth_address"],
                "nonce": 0,
                "yParity": 0,
                "r": 1,
                "s": 1,
            }
        ],
    }
    preimage, is_typed = build_tx_preimage(txn)
    assert is_typed is True
    assert preimage.hex() == fx["set_code_preimage_hex"]


def test_dynamic_fee_preimage_matches_js(fx):
    txn = {
        "type": 2,
        "to": bytes.fromhex(fx["tx_to"][2:]),
        "value": 0,
        "gas": 21000,
        "maxFeePerGas": 2_000_000_000,
        "maxPriorityFeePerGas": 1_000_000_000,
        "nonce": 0,
        "chainId": 1,
        "data": b"",
        "accessList": [],
    }
    preimage, is_typed = build_tx_preimage(txn)
    assert is_typed is True
    assert preimage.hex() == fx["dyn_fee_preimage_hex"]
