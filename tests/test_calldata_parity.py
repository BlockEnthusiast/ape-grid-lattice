"""
Parity tests for the EVM calldata decoder (ape_grid.calldata).

Asserts that the RLP-encoded decoder bytes our Python `encode_evm_decoder`
produces match the JS reference (which mirrors gridplus-sdk's own algorithm
using @ethereumjs/rlp).
"""

import json
from pathlib import Path

import pytest

from ape_grid.calldata import encode_evm_decoder, function_selector


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "fixtures.json"


@pytest.fixture(scope="module")
def fx():
    if not FIXTURE_PATH.exists():
        pytest.skip("fixtures.json missing")
    return json.loads(FIXTURE_PATH.read_text())


def test_decoder_transfer_matches_js(fx):
    assert encode_evm_decoder("transfer(address,uint256)").hex() == fx["decoder_transfer_hex"]


def test_decoder_approve_matches_js(fx):
    assert encode_evm_decoder("approve(address,uint256)").hex() == fx["decoder_approve_hex"]


def test_decoder_swap_with_array_matches_js(fx):
    sig = "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"
    assert encode_evm_decoder(sig).hex() == fx["decoder_swap_hex"]


def test_decoder_mixed_basic_types_matches_js(fx):
    assert encode_evm_decoder("foo(bytes32,bool,int128)").hex() == fx["decoder_bytes32_hex"]


def test_function_selector_basic():
    # transfer(address,uint256) selector is well-known
    assert function_selector("transfer(address,uint256)").hex() == "a9059cbb"


def test_tuple_param_raises_not_implemented():
    with pytest.raises(NotImplementedError):
        encode_evm_decoder("foo((uint256,address))")
