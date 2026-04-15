"""
Cross-validation tests: Python protocol port vs. reference JS output.

Fixtures in tests/fixtures/fixtures.json are produced by tests/fixtures/generate.js
using the *same* npm libraries (crc-32, aes-js, elliptic) that gridplus-sdk
depends on, mirroring its exact algorithms. A byte-for-byte match between our
Python port and those fixtures is the strongest parity signal short of running
against a physical Lattice.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import (
    derive_private_key,
    SECP256R1,
)

from ape_grid.protocol import encoding, secure_channel
from ape_grid.protocol.constants import (
    LatticeSecureEncryptedRequestType,
)


FIXTURE_PATH = Path(__file__).parent / "fixtures" / "fixtures.json"


@pytest.fixture(scope="module")
def fx():
    if not FIXTURE_PATH.exists():
        pytest.skip(
            "fixtures.json missing — run `cd tests/fixtures && npm i && node generate.js`"
        )
    return json.loads(FIXTURE_PATH.read_text())


def _priv_from_hex(hex_scalar: str) -> ec.EllipticCurvePrivateKey:
    return derive_private_key(int(hex_scalar, 16), SECP256R1())


# ---------- crypto primitives ----------

def test_crc32_matches_js(fx):
    data = bytes.fromhex(fx["crc_sample_hex"])
    assert encoding.crc32(data) == fx["crc_sample_value"]


def test_p256_public_key_matches_js(fx):
    priv = _priv_from_hex(fx["app_priv_hex"])
    assert secure_channel.public_key_uncompressed(priv).hex() == fx["app_pub_uncompressed_hex"]


def test_ecdh_shared_secret_matches_js(fx):
    app_priv = _priv_from_hex(fx["app_priv_hex"])
    dev_pub = secure_channel.load_public_key_uncompressed(
        bytes.fromhex(fx["dev_pub_uncompressed_hex"])
    )
    secret = secure_channel.shared_secret(app_priv, dev_pub)
    assert secret.hex() == fx["shared_secret_hex"]


def test_aes256_cbc_static_iv_matches_js(fx):
    key = bytes.fromhex(fx["shared_secret_hex"])
    plain = bytes.fromhex(fx["aes_plain_hex"])
    cipher = secure_channel.aes_encrypt(plain, key)
    assert cipher.hex() == fx["aes_cipher_hex"]
    # Round-trip (strip PKCS7 since reference used pkcs7 pad)
    decrypted = secure_channel.aes_decrypt(cipher, key)
    pad = decrypted[-1]
    assert decrypted[:-pad] == plain


def test_ephemeral_id_matches_js(fx):
    secret = bytes.fromhex(fx["shared_secret_hex"])
    assert secure_channel.ephemeral_id(secret) == fx["ephemeral_id"]


def test_pair_digest_matches_generate_app_secret(fx):
    # digest = sha256(appPub || nameBuf || pairingSecret)
    preimage = (
        bytes.fromhex(fx["app_pub_uncompressed_hex"])
        + bytes.fromhex(fx["pair_name_buf_hex"])
        + fx["pair_secret"].encode()
    )
    assert hashlib.sha256(preimage).hexdigest() == fx["pair_digest_hex"]


# ---------- framing ----------

def test_connect_frame_matches_js(fx):
    msg_id = bytes.fromhex(fx["msg_id_hex"])
    app_pub = bytes.fromhex(fx["app_pub_uncompressed_hex"])
    frame = encoding.build_connect_request(app_pub, msg_id)
    assert frame.hex() == fx["connect_frame_hex"]


def test_encrypted_frame_zero_finalize_pairing_matches_js(fx):
    """
    The reference builds an encrypted frame with an all-zero 99-byte
    finalizePairing payload. Checks framing, checksum, and AES output parity.
    """
    msg_id = bytes.fromhex(fx["msg_id_hex"])
    secret = bytes.fromhex(fx["shared_secret_hex"])
    frame = encoding.build_encrypted_request(
        request_type=LatticeSecureEncryptedRequestType.FINALIZE_PAIRING,
        request_data=bytes(99),
        shared_secret=secret,
        msg_id=msg_id,
    )
    assert frame.hex() == fx["encrypted_frame_zero_pair_hex"]


# ---------- per-request encoders ----------

def test_encode_get_addresses_matches_js(fx):
    wallet_uid = bytes.fromhex(fx["wallet_uid_hex"])
    start_path = [
        (44 | 0x80000000),
        (60 | 0x80000000),
        (0 | 0x80000000),
        0,
        0,
    ]
    payload = encoding.encode_get_addresses_request(
        wallet_uid=wallet_uid,
        start_path=start_path,
        n=1,
        flag=0,
        iter_idx=0,
    )
    assert payload.hex() == fx["get_addresses_payload_hex"]


# ---------- smoke: round-trip through our own pack/parse with a valid response shape ----------

def test_build_signer_path_buf_matches_js(fx):
    buf = encoding.build_signer_path_buf(fx["signer_path"])
    assert buf.hex() == fx["signer_path_buf_hex"]


def test_encode_generic_signing_request_matches_js(fx):
    req, extra = encoding.encode_generic_signing_request(
        signer_path=fx["signer_path"],
        payload=bytes.fromhex(fx["personal_msg_hex"]),
        curve=0,        # SECP256K1
        hash_type=1,    # KECCAK256
        encoding_type=1,  # NONE
        omit_pubkey=False,
    )
    assert req.hex() == fx["generic_signing_req_hex"]
    assert extra == []  # small payload, no extra frames


def test_encode_generic_signing_multi_frame_matches_js(fx):
    """2200-byte payload → base 1519 + 1 extra frame of 681 bytes (with len prefix)."""
    base, extras = encoding.encode_generic_signing_request(
        signer_path=fx["signer_path"],
        payload=bytes.fromhex(fx["big_payload_hex"]),
        curve=0,
        hash_type=1,
        encoding_type=4,
        omit_pubkey=False,
    )
    assert base.hex() == fx["big_base_req_hex"]
    assert len(extras) == len(fx["big_extra_payloads_hex"])
    for got, want in zip(extras, fx["big_extra_payloads_hex"]):
        assert got.hex() == want


def test_encode_sign_envelope_matches_js(fx):
    req = bytes.fromhex(fx["generic_signing_req_hex"])
    env = encoding.encode_sign_envelope(
        schema=5,
        wallet_uid=bytes.fromhex(fx["wallet_uid_hex"]),
        req_payload=req,
    )
    assert env.hex() == fx["sign_envelope_hex"]


def test_parse_der_signature_matches_js(fx):
    der = bytes.fromhex(fx["der_sample_hex"])
    r, s = encoding.parse_der_signature(der)
    assert encoding._fix_len(r, 32).hex() == fx["der_sample_r_hex"]
    assert encoding._fix_len(s, 32).hex() == fx["der_sample_s_hex"]


def test_parse_response_rejects_bad_checksum():
    # Minimal well-formed success frame: [v1][type0][id][len=1][responseCode=0][crc]
    payload = b"\x00"
    header = bytes([0x01, 0x00]) + b"\x00\x00\x00\x01" + struct.pack(">H", 1) + payload
    good = header + struct.pack(">I", encoding.crc32(header))
    parsed = encoding.parse_response(good)
    assert parsed.response_code == 0
    with pytest.raises(ValueError):
        encoding.parse_response(good[:-1] + b"\x00")
