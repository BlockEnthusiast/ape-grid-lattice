"""
Lattice message framing + encrypted payload packing.

Ported from gridplus-sdk:
  protocol/secureMessages.ts  (serializeSecureRequestMsg, encrypted payload)
  util.ts                     (parseLattice1Response, checksum)
  functions/getAddresses.ts   (encode/decode addresses request)
"""

from __future__ import annotations

import os
import struct
import zlib
from dataclasses import dataclass

from . import secure_channel
from .constants import (
    ADDR_STR_LEN,
    CHECKSUM_SIZE,
    DATA_REQ_CONNECT,
    DATA_REQ_ENCRYPTED,
    EPHEMERAL_PUB_SIZE,
    HEADER_SIZE,
    LatticeGetAddressesFlag,
    LatticeMsgType,
    LatticeProtocolVersion,
    LatticeResponseCode,
    LatticeSecureEncryptedRequestType,
    LatticeSecureMsgType,
    MSG_ID_LEN,
    PAYLOAD_REQ_CONNECT,
    PAYLOAD_REQ_ENCRYPTED,
    REQUEST_DATA_SIZES,
    RESPONSE_DATA_SIZES,
    RESPONSE_MESSAGES,
)


# ---------- CRC32 ----------

def crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


# ---------- Outer frame (request) ----------

def _pack_outer(secure_msg_type: int, msg_id: bytes, payload_data: bytes) -> bytes:
    if len(msg_id) != MSG_ID_LEN:
        raise ValueError("msg_id must be 4 bytes")

    if secure_msg_type == LatticeSecureMsgType.CONNECT:
        payload_len = PAYLOAD_REQ_CONNECT
        if len(payload_data) != payload_len - 1:
            raise ValueError(f"connect payload must be {payload_len - 1} bytes")
    elif secure_msg_type == LatticeSecureMsgType.ENCRYPTED:
        payload_len = PAYLOAD_REQ_ENCRYPTED
        if len(payload_data) != payload_len - 1:
            raise ValueError(f"encrypted payload must be {payload_len - 1} bytes")
    else:
        raise ValueError("invalid secure msg type")

    buf = bytearray()
    # header: version(1) type(1) id(4) len(2 BE)
    buf.append(LatticeProtocolVersion.V1)
    buf.append(LatticeMsgType.SECURE)
    buf += msg_id
    buf += struct.pack(">H", payload_len)
    # payload: requestType(1) + data
    buf.append(secure_msg_type)
    buf += payload_data
    # checksum (BE)
    buf += struct.pack(">I", crc32(bytes(buf)))
    return bytes(buf)


def build_connect_request(app_pubkey_uncompressed: bytes, msg_id: bytes) -> bytes:
    if len(app_pubkey_uncompressed) != EPHEMERAL_PUB_SIZE:
        raise ValueError("app pubkey must be 65 bytes uncompressed")
    data = bytearray(DATA_REQ_CONNECT)
    data[0:65] = app_pubkey_uncompressed
    return _pack_outer(LatticeSecureMsgType.CONNECT, msg_id, bytes(data))


def build_encrypted_request(
    request_type: int,
    request_data: bytes,
    shared_secret: bytes,
    msg_id: bytes,
) -> bytes:
    expected = REQUEST_DATA_SIZES[request_type]
    if len(request_data) != expected:
        raise ValueError(
            f"request data must be {expected} bytes for type {request_type}"
        )

    # Pre-encryption plaintext: [requestType(1)][data][crc32(4 LE)]
    pre = bytearray(1 + expected)
    pre[0] = request_type
    pre[1 : 1 + expected] = request_data
    cs = crc32(bytes(pre))

    # Fixed-size 1728-byte AES plaintext buffer; tail after checksum is zero-filled.
    plain = bytearray(DATA_REQ_ENCRYPTED)
    plain[: len(pre)] = pre
    struct.pack_into("<I", plain, len(pre), cs)
    # NOTE: bytes at [len(pre)+4 : 1728] remain zero

    # AES-256-CBC encrypt; plaintext length is already a multiple of 16 (1728).
    cipher = secure_channel.aes_encrypt(bytes(plain), shared_secret)

    eph_id = secure_channel.ephemeral_id(shared_secret)
    payload = bytearray(PAYLOAD_REQ_ENCRYPTED - 1)
    struct.pack_into("<I", payload, 0, eph_id)
    payload[4 : 4 + DATA_REQ_ENCRYPTED] = cipher
    return _pack_outer(
        LatticeSecureMsgType.ENCRYPTED, msg_id, bytes(payload)
    )


# ---------- Outer frame (response) ----------

@dataclass
class ParsedResponse:
    data: bytes
    response_code: int
    error_message: str = ""


def parse_response(frame: bytes) -> ParsedResponse:
    """
    Mirrors parseLattice1Response. Raises on framing errors.
    """
    if len(frame) < HEADER_SIZE + 1 + CHECKSUM_SIZE:
        raise ValueError("response too short")

    off = 0
    if frame[off] != LatticeProtocolVersion.V1:
        raise ValueError("incorrect protocol version")
    off += 1
    if frame[off] != LatticeMsgType.RESPONSE:
        raise ValueError("incorrect response msg type")
    off += 1
    # msg id
    off += 4
    payload_len = struct.unpack(">H", frame[off : off + 2])[0]
    off += 2
    payload = frame[off : off + payload_len]
    off += payload_len

    # Verify checksum (over everything up to but not including the trailing 4 CRC bytes)
    got_cs = struct.unpack(">I", frame[off : off + 4])[0]
    want_cs = crc32(frame[: len(frame) - 4])
    if got_cs != want_cs:
        raise ValueError("bad response checksum")

    response_code = payload[0]
    if response_code != LatticeResponseCode.SUCCESS:
        msg = RESPONSE_MESSAGES.get(response_code, "Unknown Error")
        return ParsedResponse(data=b"", response_code=response_code, error_message=msg)

    return ParsedResponse(data=payload[1:], response_code=response_code)


# ---------- Decrypt encrypted response payload ----------

@dataclass
class DecryptedResponse:
    new_ephemeral_pub: bytes  # 65-byte uncompressed
    data: bytes               # request-type-specific decrypted payload


def decrypt_response(
    encrypted_payload: bytes,
    request_type: int,
    shared_secret: bytes,
) -> DecryptedResponse:
    """
    Inverse of build_encrypted_request. `encrypted_payload` is the first
    DATA_REQ_ENCRYPTED (1728) bytes of the response payload.
    """
    if len(encrypted_payload) < DATA_REQ_ENCRYPTED:
        raise ValueError("encrypted response payload too short")
    cipher = encrypted_payload[:DATA_REQ_ENCRYPTED]
    plain = secure_channel.aes_decrypt(cipher, shared_secret)

    data_sz = RESPONSE_DATA_SIZES[request_type]
    checksum_off = EPHEMERAL_PUB_SIZE + data_sz
    new_eph_pub = plain[:EPHEMERAL_PUB_SIZE]
    data = plain[EPHEMERAL_PUB_SIZE:checksum_off]
    got_cs = struct.unpack(">I", plain[checksum_off : checksum_off + 4])[0]
    want_cs = crc32(plain[:checksum_off])
    if got_cs != want_cs:
        raise ValueError("decrypted response checksum mismatch")

    return DecryptedResponse(new_ephemeral_pub=new_eph_pub, data=data)


# ---------- request-specific encoders / decoders ----------

def encode_get_addresses_request(
    wallet_uid: bytes,
    start_path: list[int],
    n: int,
    flag: int = LatticeGetAddressesFlag.NONE,
    iter_idx: int = 0,
) -> bytes:
    """
    54-byte payload:
      walletUID(32) | pathDepth_IterIdx(1) | 5 * u32 BE | (flag<<4 | n)(1)
    """
    if len(wallet_uid) != 32:
        raise ValueError("walletUID must be 32 bytes")
    if not 2 <= len(start_path) <= 5:
        raise ValueError("start_path length must be 2-5")
    if not 0 <= iter_idx <= 5:
        raise ValueError("iter_idx must be 0-5")
    if iter_idx > len(start_path):
        raise ValueError("iter_idx cannot exceed path depth")
    if not 0 <= n <= 0x0F:
        raise ValueError("n must fit in 4 bits")
    if not 0 <= flag <= 0x0F:
        raise ValueError("flag must fit in 4 bits")

    buf = bytearray(54)
    buf[0:32] = wallet_uid
    buf[32] = ((iter_idx & 0x0F) << 4) | (len(start_path) & 0x0F)
    for i in range(5):
        v = start_path[i] if i < len(start_path) else 0
        struct.pack_into(">I", buf, 33 + 4 * i, v & 0xFFFFFFFF)
    buf[53] = ((flag & 0x0F) << 4) | (n & 0x0F)
    return bytes(buf)


def decode_get_addresses_response(
    data: bytes,
    flag: int = LatticeGetAddressesFlag.NONE,
) -> list:
    """
    Pubkey flags return raw bytes; otherwise returns address/XPUB strings.
    """
    is_pubkey = flag in (
        LatticeGetAddressesFlag.SECP256K1_PUBKEY,
        LatticeGetAddressesFlag.ED25519_PUBKEY,
        LatticeGetAddressesFlag.BLS12_381_PUBKEY,
    )
    resp_len = RESPONSE_DATA_SIZES[LatticeSecureEncryptedRequestType.GET_ADDRESSES]
    off = 0
    out: list = []

    if is_pubkey:
        off += 1  # skip pubkey type tag
        slot = 113 if flag == LatticeGetAddressesFlag.ED25519_PUBKEY else 65
        while off < resp_len:
            chunk = data[off : off + slot]
            off += slot
            if all(b == 0 for b in chunk):
                continue
            if flag == LatticeGetAddressesFlag.ED25519_PUBKEY:
                out.append(bytes(chunk[:32]))
            elif flag == LatticeGetAddressesFlag.BLS12_381_PUBKEY:
                out.append(bytes(chunk[:48]))
            else:
                out.append(bytes(chunk))
        return out

    while off < resp_len:
        chunk = data[off : off + ADDR_STR_LEN]
        off += ADDR_STR_LEN
        null = chunk.find(b"\x00")
        if null <= 0:
            continue
        s = chunk[:null].decode("utf-8", errors="ignore")
        s = "".join(ch for ch in s if 0x20 <= ord(ch) < 0x7F)
        if s:
            out.append(s)
    return out


# ---------- sign: outer envelope ----------

def encode_sign_envelope(
    schema: int,
    wallet_uid: bytes,
    req_payload: bytes,
    has_extra_payloads: int = 0,
    req_max_data_sz: int = 1678,
) -> bytes:
    """
    Mirrors functions/sign.ts#encodeSignRequest. 1680-byte buffer:
        hasExtra(1) | schema(1) | walletUID(32) | reqPayload(...) | zero-pad
    """
    if len(wallet_uid) != 32:
        raise ValueError("walletUID must be 32 bytes")
    if has_extra_payloads not in (0, 1):
        raise ValueError("has_extra_payloads must be 0 or 1")
    total = 2 + req_max_data_sz
    if 2 + 32 + len(req_payload) > total:
        raise ValueError("req_payload too large for sign envelope")
    buf = bytearray(total)
    buf[0] = has_extra_payloads
    buf[1] = schema & 0xFF
    buf[2:34] = wallet_uid
    buf[34 : 34 + len(req_payload)] = req_payload
    return bytes(buf)


# ---------- sign: generic signing request ----------

def build_signer_path_buf(signer_path: list[int], var_addr_path_sz_allowed: bool = True) -> bytes:
    """
    Mirrors util.ts#buildSignerPathBuf. 24 bytes:
        pathLen(u32 LE) | 5 * u32 LE  (zero-padded if path shorter)
    """
    if var_addr_path_sz_allowed and len(signer_path) > 5:
        raise ValueError("Signer path must be <=5 indices")
    if not var_addr_path_sz_allowed and len(signer_path) != 5:
        raise ValueError("Signer path must be exactly 5 indices on this firmware")
    buf = bytearray(24)
    struct.pack_into("<I", buf, 0, len(signer_path))
    for i in range(5):
        v = signer_path[i] if i < len(signer_path) else 0
        struct.pack_into("<I", buf, 4 + 4 * i, v & 0xFFFFFFFF)
    return bytes(buf)


def encode_generic_signing_request(
    signer_path: list[int],
    payload: bytes,
    curve: int,
    hash_type: int,
    encoding_type: int,
    omit_pubkey: bool = False,
    fw=None,
    decoder_bytes: bytes = b"",
) -> tuple[bytes, list[bytes]]:
    """
    Generic signing request.

    Mirrors genericSigning.ts#buildGenericSigningMsgRequest. Returns
    `(base_request, extra_payloads)` where:
      - `base_request` is the `baseReqSz`-sized inner generic-signing buffer
        (pass to `encode_sign_envelope` with schema=GENERIC).
      - `extra_payloads` is a list of `[length(4 LE) | frame_bytes]` chunks
        for follow-up sign requests; empty if the payload fits in baseDataSz.

    If the payload exceeds `fw.gs_max_expanded_sz` and prehash is allowed,
    the payload is keccak'd/sha256'd locally and the device signs the digest.

    Layout of base buffer:
        encoding(4 LE) | hashType(1) | curveType(1) | signerPath(24)
        | omitPubkey(1) | payloadDataSz(2 LE) | payloadBytes | zero-pad
    """
    from .firmware import FW_DEFAULT
    from .constants import LatticeSignHash

    fw = fw or FW_DEFAULT
    base_req_sz = fw.gs_base_req_sz
    base_data_sz = fw.gs_base_data_sz
    max_expanded = fw.gs_max_expanded_sz

    if len(payload) == 0:
        raise ValueError("Payload cannot be empty")

    # `payload_data_sz` is the message length the device should hash/sign —
    # always the *original* payload length, even if we append a decoder block.
    payload_data_sz = len(payload)
    extra_payloads: list[bytes] = []
    did_prehash = False
    data_to_copy = payload

    # Optionally append the calldata decoder block:
    #   [reserved(4 LE)][decoder_len(4 LE)][decoder_bytes]
    # Only attached if the combined message + decoder still fits in maxExpandedSz.
    if decoder_bytes:
        if len(decoder_bytes) > fw.decoder_max_sz:
            raise ValueError(
                f"Decoder too large: {len(decoder_bytes)} > {fw.decoder_max_sz}"
            )
        decoder_block_sz = 8 + len(decoder_bytes)
        if len(payload) + decoder_block_sz <= max_expanded:
            decoder_block = (
                struct.pack("<I", fw.decoder_reserved)
                + struct.pack("<I", len(decoder_bytes))
                + decoder_bytes
            )
            data_to_copy = payload + decoder_block
        # If it doesn't fit, silently drop the decoder (mirrors TS behavior).

    if len(data_to_copy) > base_data_sz:
        if fw.prehash_allowed and len(payload) > max_expanded:
            # Too big even with extra frames — prehash and sign the digest.
            # Note: the decoder block is dropped in this path (matches TS).
            did_prehash = True
            if hash_type == LatticeSignHash.NONE:
                raise ValueError("Message too large to send and hashType=NONE")
            import hashlib
            if hash_type == LatticeSignHash.KECCAK256:
                from eth_utils import keccak
                data_to_copy = keccak(payload)
            elif hash_type == LatticeSignHash.SHA256:
                data_to_copy = hashlib.sha256(payload).digest()
            else:
                raise ValueError(f"Unsupported hash type: {hash_type}")
        else:
            # Split the overflow (message + optional decoder) across extra-data frames.
            full = data_to_copy
            data_to_copy = full[:base_data_sz]
            overflow = full[base_data_sz:]
            frame_sz = fw.extra_data_frame_sz
            for i in range(0, len(overflow), frame_sz):
                frame = overflow[i : i + frame_sz]
                extra_payloads.append(struct.pack("<I", len(frame)) + frame)

    buf = bytearray(base_req_sz)
    off = 0
    struct.pack_into("<I", buf, off, encoding_type)
    off += 4
    buf[off] = hash_type
    off += 1
    buf[off] = curve
    off += 1
    buf[off : off + 24] = build_signer_path_buf(signer_path, fw.var_addr_path_sz_allowed)
    off += 24
    buf[off] = 1 if omit_pubkey else 0
    off += 1
    struct.pack_into("<H", buf, off, payload_data_sz)
    off += 2
    buf[off : off + len(data_to_copy)] = data_to_copy
    return bytes(buf), extra_payloads


# ---------- sign: DER + response parsing ----------

def parse_der_signature(der: bytes) -> tuple[bytes, bytes]:
    """
    Minimal DER (r, s) parser matching util.ts#parseDER. Returns raw r, s
    bytes (variable-length, may have leading zero).
    """
    if len(der) < 2 or der[0] != 0x30 or der[2] != 0x02:
        raise ValueError("invalid DER signature")
    off = 3
    r_len = der[off]
    off += 1
    r = der[off : off + r_len]
    off += r_len
    if der[off] != 0x02:
        raise ValueError("invalid DER signature")
    off += 1
    s_len = der[off]
    off += 1
    s = der[off : off + s_len]
    return r, s


def _fix_len(buf: bytes, length: int) -> bytes:
    if len(buf) < length:
        return b"\x00" * (length - len(buf)) + buf
    return buf[-length:]


@dataclass
class SecpSignResponse:
    pubkey: bytes      # 33 (compressed) or 65 (uncompressed) bytes, or b"" if omitted
    r: bytes           # 32 bytes
    s: bytes           # 32 bytes
    digest: bytes = b""  # 32 bytes if firmware included one


def parse_generic_signing_response_secp256k1(
    data: bytes, omit_pubkey: bool = False
) -> SecpSignResponse:
    """
    Mirrors genericSigning.ts#parseGenericSigningResponse for curve=SECP256K1.
    """
    off = 0
    pubkey = b""
    if not omit_pubkey:
        compression = data[off]
        off += 1
        if compression in (0x02, 0x03):
            pubkey = bytes([compression]) + bytes(data[off : off + 32])
        elif compression == 0x04:
            pubkey = bytes([compression]) + bytes(data[off : off + 64])
        else:
            raise ValueError(f"bad pubkey compression byte: {compression:#x}")
        off += 64  # TS SDK advances by 64 regardless of compression
    else:
        off += 65

    sig_len = 2 + data[off + 1]
    r, s = parse_der_signature(bytes(data[off : off + sig_len]))
    off += 74  # DER slot is always padded to 74

    digest = b""
    if len(data) >= off + 32:
        candidate = bytes(data[off : off + 32])
        # Match TS: a digest of all zeros = padding, not an actual digest.
        if any(b != 0 for b in candidate):
            digest = candidate

    return SecpSignResponse(
        pubkey=pubkey, r=_fix_len(r, 32), s=_fix_len(s, 32), digest=digest
    )


# ---------- sign: v recovery ----------

def recover_y_parity(msg_hash: bytes, r: bytes, s: bytes, expected_pubkey: bytes) -> int:
    """
    Return 0 or 1 — which recovery id yields the expected pubkey.

    `expected_pubkey` is what the Lattice returned (compressed 33 or uncompressed 65).
    Comparison is done in uncompressed (64-byte, no 0x04 prefix) form to avoid
    compression mismatches.
    """
    try:
        from eth_keys import keys  # type: ignore
    except ImportError as err:
        raise RuntimeError("eth_keys required for v recovery") from err

    # Normalize expected pubkey to 64-byte uncompressed-no-prefix form
    if len(expected_pubkey) == 33 and expected_pubkey[0] in (0x02, 0x03):
        from coincurve import PublicKey  # type: ignore

        expected = PublicKey(expected_pubkey).format(compressed=False)[1:]
    elif len(expected_pubkey) == 65 and expected_pubkey[0] == 0x04:
        expected = expected_pubkey[1:]
    elif len(expected_pubkey) == 64:
        expected = expected_pubkey
    else:
        raise ValueError("unsupported expected pubkey format")

    for v in (0, 1):
        sig = keys.Signature(vrs=(v, int.from_bytes(r, "big"), int.from_bytes(s, "big")))
        try:
            recovered = sig.recover_public_key_from_msg_hash(msg_hash).to_bytes()
        except Exception:
            continue
        if recovered == expected:
            return v
    raise ValueError("failed to recover y-parity")


def new_msg_id() -> bytes:
    return os.urandom(MSG_ID_LEN)
