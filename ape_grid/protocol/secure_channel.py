"""
P-256 keypair + ECDH + AES-256-CBC with static IV.

Mirrors gridplus-sdk:
  aes256_encrypt / aes256_decrypt (util.ts)
  getSharedSecret (shared/utilities.ts)
  getP256KeyPair / getP256KeyPairFromPub (util.ts)
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
    load_der_private_key,
)

from .constants import AES_IV, DER_SIG_PADDED_SIZE


CURVE = ec.SECP256R1()


# ---------- keys ----------

def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def private_key_to_bytes(priv: ec.EllipticCurvePrivateKey) -> bytes:
    """PKCS8 DER — stable on-disk format."""
    return priv.private_bytes(
        encoding=Encoding.DER,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )


def private_key_from_bytes(data: bytes) -> ec.EllipticCurvePrivateKey:
    key = load_der_private_key(data, password=None)
    assert isinstance(key, ec.EllipticCurvePrivateKey)
    return key


def public_key_uncompressed(priv_or_pub) -> bytes:
    """Return the 65-byte uncompressed SEC1 point (0x04 || X || Y)."""
    if isinstance(priv_or_pub, ec.EllipticCurvePrivateKey):
        pub = priv_or_pub.public_key()
    else:
        pub = priv_or_pub
    return pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def load_public_key_uncompressed(raw: bytes) -> ec.EllipticCurvePublicKey:
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("Expected 65-byte uncompressed P-256 point")
    return ec.EllipticCurvePublicKey.from_encoded_point(CURVE, raw)


# ---------- ECDH ----------

def shared_secret(priv: ec.EllipticCurvePrivateKey, pub: ec.EllipticCurvePublicKey) -> bytes:
    """
    Standard ECDH: x-coordinate of priv * pub, zero-padded to 32 bytes big-endian.

    Matches elliptic.js `key.derive(other.getPublic()).toArray('be', 32)`.
    """
    secret = priv.exchange(ec.ECDH(), pub)
    if len(secret) < 32:
        secret = secret.rjust(32, b"\x00")
    return secret


# ---------- AES-256-CBC with static IV ----------

def aes_encrypt(data: bytes, key: bytes) -> bytes:
    if len(data) % 16 != 0:
        padder = sym_padding.PKCS7(128).padder()
        data = padder.update(data) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(AES_IV)).encryptor()
    return cipher.update(data) + cipher.finalize()


def aes_decrypt(data: bytes, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(AES_IV)).decryptor()
    return cipher.update(data) + cipher.finalize()


# ---------- ECDSA sign (pre-hashed SHA-256) -> padded DER ----------

def sign_digest_der_padded(priv: ec.EllipticCurvePrivateKey, digest: bytes) -> bytes:
    """
    Sign a pre-computed SHA-256 digest; return DER-encoded signature right-padded
    with zeros to DER_SIG_PADDED_SIZE bytes (matches toPaddedDER).
    """
    der = priv.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    if len(der) > DER_SIG_PADDED_SIZE:
        # Re-encode to ensure minimal form (cryptography already does this)
        r, s = decode_dss_signature(der)
        der = encode_dss_signature(r, s)
    if len(der) > DER_SIG_PADDED_SIZE:
        raise ValueError(f"DER signature too large: {len(der)} bytes")
    return der + b"\x00" * (DER_SIG_PADDED_SIZE - len(der))


# ---------- Ephemeral ID (first 4 bytes of sha256(sharedSecret)) ----------

def ephemeral_id(secret: bytes) -> int:
    """
    Matches getEphemeralId: parseInt(sha256(secret)[0:4].hex(), 16) — BE interpretation.
    """
    return int.from_bytes(hashlib.sha256(secret).digest()[:4], "big")
