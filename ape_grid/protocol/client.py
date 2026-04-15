"""
High-level LatticeClient.

Tied together by the encrypted_request() method, which:
  1. Packs the request into an encrypted frame keyed off the current shared secret.
  2. POSTs it via the transport.
  3. Parses the outer response.
  4. Decrypts the inner payload.
  5. Rotates the client's ephemeral pub to the one returned by the device.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from . import encoding, pairing, secure_channel
from .constants import (
    DEFAULT_APP_NAME,
    DEFAULT_BASE_URL,
    LatticeGetAddressesFlag,
    LatticeResponseCode,
    LatticeSecureEncryptedRequestType,
    LatticeSignCurve,
    LatticeSignEncoding,
    LatticeSignHash,
    LatticeSignSchema,
    RESPONSE_MESSAGES,
)
from .firmware import FW_DEFAULT, FirmwareConstants
from .transport import CloudTransport


class LatticeError(RuntimeError):
    def __init__(self, response_code: int, message: str = ""):
        self.response_code = response_code
        super().__init__(message or RESPONSE_MESSAGES.get(response_code, "Unknown error"))


@dataclass
class LatticeClient:
    device_id: str
    app_key_path: Optional[Path] = None
    app_name: str = DEFAULT_APP_NAME
    base_url: str = DEFAULT_BASE_URL
    fw: FirmwareConstants = FW_DEFAULT
    _state: Optional[pairing.ClientState] = field(default=None, repr=False)
    _transport: Optional[CloudTransport] = field(default=None, repr=False)

    def __post_init__(self):
        if self._transport is None:
            self._transport = CloudTransport(device_id=self.device_id, base_url=self.base_url)
        app_priv = (
            pairing.load_or_create_app_key(self.app_key_path)
            if self.app_key_path is not None
            else secure_channel.generate_private_key()
        )
        self._state = pairing.ClientState(
            device_id=self.device_id, app_name=self.app_name, app_priv=app_priv
        )

    # ---- lifecycle ----

    def connect(self) -> pairing.ConnectResult:
        """
        Send CONNECT. If device was already paired to this app key, returns
        is_paired=True; otherwise the device enters pairing mode and you must
        call pair() within 60 seconds with the 8-char secret shown on-screen.
        """
        assert self._state and self._transport
        msg_id = encoding.new_msg_id()
        frame = encoding.build_connect_request(self._state.app_pub_bytes, msg_id)
        raw = self._transport.send(frame)
        parsed = encoding.parse_response(raw)
        if parsed.response_code != LatticeResponseCode.SUCCESS:
            raise LatticeError(parsed.response_code, parsed.error_message)
        return pairing.decode_connect_response(parsed.data, self._state)

    def pair(self, pairing_secret: str) -> None:
        """Complete pairing with the 8-char secret shown on the Lattice."""
        assert self._state
        payload = pairing.encode_pair_request(self._state, pairing_secret)
        self._encrypted_request(
            LatticeSecureEncryptedRequestType.FINALIZE_PAIRING, payload
        )
        self._state.is_paired = True

    # ---- RPCs ----

    def get_addresses(
        self,
        start_path: list[int],
        n: int = 1,
        flag: int = LatticeGetAddressesFlag.NONE,
        iter_idx: int = 0,
    ) -> list:
        assert self._state
        if self._state.active_wallet_uid is None:
            raise LatticeError(0, "No active wallet — reconnect to sync wallet state.")
        payload = encoding.encode_get_addresses_request(
            wallet_uid=self._state.active_wallet_uid,
            start_path=start_path,
            n=n,
            flag=flag,
            iter_idx=iter_idx,
        )
        data = self._encrypted_request(
            LatticeSecureEncryptedRequestType.GET_ADDRESSES, payload
        )
        return encoding.decode_get_addresses_response(data, flag)

    def sign_generic(
        self,
        signer_path: list[int],
        payload: bytes,
        curve: int = LatticeSignCurve.SECP256K1,
        hash_type: int = LatticeSignHash.KECCAK256,
        encoding_type: int = LatticeSignEncoding.NONE,
        omit_pubkey: bool = False,
        decoder_bytes: bytes = b"",
    ) -> encoding.SecpSignResponse:
        """
        Submit a generic signing request, transparently handling multi-frame
        `extraData` follow-ups for payloads larger than `fw.gs_base_data_sz`.

        Currently supports the SECP256K1 curve response path (ETH personal_sign,
        EIP-712 prehashed, EVM transactions).
        """
        assert self._state
        if self._state.active_wallet_uid is None:
            raise LatticeError(0, "No active wallet — reconnect to sync wallet state.")

        base_req, extra_payloads = encoding.encode_generic_signing_request(
            signer_path=signer_path,
            payload=payload,
            curve=curve,
            hash_type=hash_type,
            encoding_type=encoding_type,
            omit_pubkey=omit_pubkey,
            fw=self.fw,
            decoder_bytes=decoder_bytes,
        )

        # First frame: base generic-signing request.
        data = self._send_sign_envelope(
            schema=LatticeSignSchema.GENERIC,
            req_payload=base_req,
            has_extra=bool(extra_payloads),
        )

        # Follow-up frames: each carries [nextCode(8) || extraFrame], schema=EXTRA_DATA.
        # The previous response's first 8 bytes are the nextCode for the chain.
        while extra_payloads:
            next_code = data[:8]
            frame = extra_payloads.pop(0)
            data = self._send_sign_envelope(
                schema=LatticeSignSchema.EXTRA_DATA,
                req_payload=next_code + frame,
                has_extra=bool(extra_payloads),
            )

        if curve != LatticeSignCurve.SECP256K1:
            raise NotImplementedError("Only SECP256K1 response parsing is implemented.")
        return encoding.parse_generic_signing_response_secp256k1(data, omit_pubkey)

    def _send_sign_envelope(
        self, schema: int, req_payload: bytes, has_extra: bool
    ) -> bytes:
        assert self._state and self._state.active_wallet_uid is not None
        envelope = encoding.encode_sign_envelope(
            schema=schema,
            wallet_uid=self._state.active_wallet_uid,
            req_payload=req_payload,
            has_extra_payloads=1 if has_extra else 0,
            req_max_data_sz=self.fw.req_max_data_sz,
        )
        return self._encrypted_request(
            LatticeSecureEncryptedRequestType.SIGN, envelope
        )

    # ---- internals ----

    def _encrypted_request(
        self, request_type: int, request_data: bytes, retries: int = 2
    ) -> bytes:
        """
        Submit an encrypted request, transparently recovering from:
          - INVALID_EPHEM_ID: reconnect to resync the ephemeral key, then retry.
          - DEVICE_BUSY: brief sleep, then retry.
        Other failures bubble up.
        """
        import time

        assert self._state and self._transport
        last_err: Optional[LatticeError] = None
        for _ in range(retries + 1):
            secret = self._state.shared_secret()
            msg_id = encoding.new_msg_id()
            frame = encoding.build_encrypted_request(
                request_type=request_type,
                request_data=request_data,
                shared_secret=secret,
                msg_id=msg_id,
            )
            raw = self._transport.send(frame)
            parsed = encoding.parse_response(raw)
            if parsed.response_code == LatticeResponseCode.SUCCESS:
                decrypted = encoding.decrypt_response(parsed.data, request_type, secret)
                self._state.ephemeral_pub = secure_channel.load_public_key_uncompressed(
                    decrypted.new_ephemeral_pub
                )
                return decrypted.data

            err = LatticeError(parsed.response_code, parsed.error_message)
            last_err = err
            if parsed.response_code == LatticeResponseCode.INVALID_EPHEM_ID:
                # Re-sync by reconnecting (refreshes ephemeral pub on both sides).
                self.connect()
                continue
            if parsed.response_code == LatticeResponseCode.DEVICE_BUSY:
                time.sleep(3)
                continue
            raise err

        assert last_err is not None
        raise last_err
