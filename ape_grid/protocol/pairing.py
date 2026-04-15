"""
Pairing flow + long-lived client key persistence.

Ported from:
  functions/connect.ts        (connect + decodeConnectResponse)
  functions/pair.ts           (pair + encodePairRequest)
  shared/utilities.ts         (parseWallets, getSharedSecret)
  util.ts                     (generateAppSecret)
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ec

from . import encoding, secure_channel
from .constants import (
    DEFAULT_APP_NAME,
    EPHEMERAL_PUB_SIZE,
    LatticeSecureEncryptedRequestType,
    PairingStatus,
)


@dataclass
class ConnectResult:
    is_paired: bool
    fw_version: tuple[int, int, int]   # (major, minor, fix)
    ephemeral_pub_raw: bytes           # 65-byte uncompressed
    active_wallet_uids: Optional[tuple[bytes, bytes]] = None  # (internal, external)


@dataclass
class ClientState:
    device_id: str
    app_name: str = DEFAULT_APP_NAME
    app_priv: ec.EllipticCurvePrivateKey = field(default_factory=secure_channel.generate_private_key)
    ephemeral_pub: Optional[ec.EllipticCurvePublicKey] = None
    is_paired: bool = False
    active_wallet_uid: Optional[bytes] = None

    @property
    def app_pub_bytes(self) -> bytes:
        return secure_channel.public_key_uncompressed(self.app_priv)

    def shared_secret(self) -> bytes:
        if self.ephemeral_pub is None:
            raise RuntimeError("No ephemeral pub yet — call connect() first")
        return secure_channel.shared_secret(self.app_priv, self.ephemeral_pub)


# ---------- persistent app key ----------

def load_or_create_app_key(path: Path) -> ec.EllipticCurvePrivateKey:
    if path.exists():
        return secure_channel.private_key_from_bytes(path.read_bytes())
    path.parent.mkdir(parents=True, exist_ok=True)
    priv = secure_channel.generate_private_key()
    path.write_bytes(secure_channel.private_key_to_bytes(priv))
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return priv


# ---------- connect response decoder ----------

def decode_connect_response(payload: bytes, state: ClientState) -> ConnectResult:
    off = 0
    is_paired = payload[off] == PairingStatus.PAIRED
    off += 1

    eph_pub_raw = bytes(payload[off : off + EPHEMERAL_PUB_SIZE])
    off += EPHEMERAL_PUB_SIZE
    state.ephemeral_pub = secure_channel.load_public_key_uncompressed(eph_pub_raw)

    fw = payload[off : off + 4]
    off += 4
    # fw = |fix|minor|major|reserved|
    fw_tuple = (fw[2], fw[1], fw[0])

    active_uids = None
    if is_paired:
        enc_wallet = payload[off : off + 160]
        off += 160
        dec = secure_channel.aes_decrypt(enc_wallet, state.shared_secret())
        # last two bytes are padding-zero sanity check
        if dec[-1] != 0 or dec[-2] != 0:
            raise RuntimeError("Failed to decrypt wallet info during connect")
        # parseWallets: two 71-byte wallet descriptors, first 32 bytes = uid
        internal_uid = bytes(dec[0:32])
        external_uid = bytes(dec[71:103])
        active_uids = (internal_uid, external_uid)
        # Prefer external if populated, else internal
        state.active_wallet_uid = (
            external_uid if any(external_uid) else internal_uid
        )

    state.is_paired = is_paired
    return ConnectResult(
        is_paired=is_paired,
        fw_version=fw_tuple,
        ephemeral_pub_raw=eph_pub_raw,
        active_wallet_uids=active_uids,
    )


# ---------- pair request encoder ----------

def encode_pair_request(state: ClientState, pairing_secret: str) -> bytes:
    """
    99-byte payload: nameBuf(25) || derSig(74).

    digest = sha256(appPubKey(65) || nameBuf(25) || pairingSecret)
    signature = P-256 ECDSA over digest, DER-encoded, right-padded to 74.
    """
    name_buf = bytearray(25)
    if pairing_secret:
        name_bytes = state.app_name.encode("utf-8")[:25]
        name_buf[: len(name_bytes)] = name_bytes

    preimage = state.app_pub_bytes + bytes(name_buf) + pairing_secret.encode("utf-8")
    digest = hashlib.sha256(preimage).digest()
    der_sig = secure_channel.sign_digest_der_padded(state.app_priv, digest)
    return bytes(name_buf) + der_sig
