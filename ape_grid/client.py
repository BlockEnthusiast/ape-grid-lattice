"""
Client wrapper that adapts the in-tree Lattice1 protocol client
(ape_grid.protocol.client.LatticeClient) to ape's signing API.

Device identity (device_id, app private key) is loaded from the plugin
data folder; pairing is done once via `ape grid pair`.
"""

import os
import rlp as _rlp
from cytoolz import dissoc
from eth_account._utils.legacy_transactions import (
    serializable_unsigned_transaction_from_dict,
)
from eth_account._utils.transaction_utils import transaction_rpc_to_rlp_structure
from eth_account.typed_transactions import TypedTransaction
from eth_utils import keccak
from functools import cached_property, lru_cache
from pathlib import Path
from typing import Any, Optional

from ape_grid.exceptions import GridDeviceError
from ape_grid.hdpath import HDAccountPath
from ape_grid.protocol.client import LatticeClient, LatticeError
from ape_grid.protocol.constants import (
    HARDENED_OFFSET,
    LatticeSignCurve,
    LatticeSignEncoding,
    LatticeSignHash,
)
from ape_grid.protocol.encoding import recover_y_parity


def hd_path_to_indices(hd_path) -> list[int]:
    """
    Convert an HD path string (e.g. "m/44'/60'/0'/0/0") or HDAccountPath into
    its list of integer indices (with the high bit set on hardened segments).
    """
    path = hd_path.path if isinstance(hd_path, HDAccountPath) else hd_path
    out: list[int] = []
    for seg in path.split("/")[1:]:
        hardened = seg.endswith("'")
        v = int(seg.rstrip("'"))
        if hardened:
            v |= HARDENED_OFFSET
        out.append(v)
    return out


def build_tx_preimage(txn: dict) -> tuple[bytes, bool]:
    """
    Construct the unsigned EIP-2718 wire bytes for a transaction.

    Returns (preimage, is_typed). Legacy txs (`type` absent or 0) → RLP-encoded
    EIP-155 unsigned. Typed (1559/2930/etc.) → `type_byte || rlp([fields])`.
    """
    tx_type = txn.get("type")
    if tx_type in (None, 0, "0x0"):
        unsigned = serializable_unsigned_transaction_from_dict(txn)
        return bytes(_rlp.encode(unsigned)), False

    typed = TypedTransaction.from_dict(txn)
    inner = typed.transaction
    without_sig = dissoc(inner.dictionary, "v", "r", "s")
    rlp_structured = transaction_rpc_to_rlp_structure(without_sig)
    unsigned_obj = inner.__class__._unsigned_transaction_serializer.from_dict(rlp_structured)
    preimage = bytes([inner.__class__.transaction_type]) + bytes(_rlp.encode(unsigned_obj))
    return preimage, True


# ---- data dir / persistent state ----

def _data_dir() -> Path:
    override = os.environ.get("APE_GRID_DATA_DIR")
    p = Path(override) if override else Path.home() / ".ape" / "grid"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _device_id_file() -> Path:
    return _data_dir() / "device_id"


def app_key_path() -> Path:
    return _data_dir() / "app_key"


def save_device_id(device_id: str) -> None:
    _device_id_file().write_text(device_id.strip())


def _load_device_id() -> str:
    f = _device_id_file()
    if not f.exists():
        raise GridDeviceError(
            "No Grid device_id saved. Run `ape grid init <device_id>` first."
        )
    return f.read_text().strip()


def make_lattice(device_id: Optional[str] = None) -> LatticeClient:
    """A LatticeClient bound to the persistent app key + saved device id."""
    return LatticeClient(
        device_id=device_id or _load_device_id(),
        app_key_path=app_key_path(),
    )


def get_dongle() -> LatticeClient:
    """A connected (and verified-paired) LatticeClient."""
    client = make_lattice()
    if not client.connect().is_paired:
        raise GridDeviceError(
            "Grid device is not paired with this client. Run `ape grid pair`."
        )
    return client


# ---- ape-facing per-account adapter ----

class GridDeviceClient:
    def __init__(self, hd_path: HDAccountPath):
        self.hd_path = hd_path

    @cached_property
    def _client(self) -> LatticeClient:
        return get_dongle()

    @cached_property
    def _indices(self) -> list[int]:
        return hd_path_to_indices(self.hd_path)

    def get_address(self) -> str:
        return self._sign_or_raise(
            lambda: self._client.get_addresses(self._indices, n=1)[0]
        )

    def sign_message(self, message: bytes) -> tuple[int, bytes, bytes]:
        """EIP-191 personal_sign — prepends the prefix and signs via generic-signing."""
        prefix = f"\x19Ethereum Signed Message:\n{len(message)}".encode()
        return self._sign_evm(
            preimage=prefix + message,
            encoding=LatticeSignEncoding.NONE,
            v_for=lambda y: 27 + y,
        )

    def sign_typed_data(
        self, domain_hash: bytes, message_hash: bytes
    ) -> tuple[int, bytes, bytes]:
        return self._sign_evm(
            preimage=b"\x19\x01" + domain_hash + message_hash,
            encoding=LatticeSignEncoding.NONE,
            v_for=lambda y: 27 + y,
        )

    def sign_transaction(
        self, txn: dict[str, Any], abi: Optional[str] = None
    ) -> tuple[int, bytes, bytes]:
        """
        Sign an Ethereum transaction. If `abi` is a canonical function signature
        (e.g. "transfer(address,uint256)") AND the tx's calldata starts with the
        matching 4-byte selector, attach a calldata decoder so the device can
        clear-sign — show "transfer(0xabc..., 1.0)" instead of raw hex.

        Legacy/EIP-155 → v = chainId*2 + 35 + yParity (or 27 + yParity if no chainId).
        Typed (0x01/0x02/0x04) → v = yParity (0 or 1).
        """
        from ape_grid.calldata import encode_evm_decoder, function_selector

        preimage, is_typed = build_tx_preimage(txn)

        decoder_bytes = b""
        if abi:
            data = txn.get("data") or b""
            if isinstance(data, str):
                data = bytes.fromhex(data[2:] if data.startswith("0x") else data)
            sel = function_selector(abi)
            if data[:4] != sel:
                raise GridDeviceError(
                    f"ABI selector {sel.hex()} does not match calldata selector "
                    f"{data[:4].hex()}; refusing to attach mismatched decoder."
                )
            decoder_bytes = encode_evm_decoder(abi)

        if is_typed:
            v_for = lambda y: y
        else:
            chain_id = txn.get("chainId") or txn.get("chain_id")
            v_for = (
                (lambda y: chain_id * 2 + 35 + y) if chain_id else (lambda y: 27 + y)
            )
        return self._sign_evm(
            preimage=preimage,
            encoding=LatticeSignEncoding.EVM,
            v_for=v_for,
            decoder_bytes=decoder_bytes,
        )

    # ---- internals ----

    def _sign_evm(
        self,
        preimage: bytes,
        encoding: int,
        v_for,
        decoder_bytes: bytes = b"",
    ) -> tuple[int, bytes, bytes]:
        """
        Common SECP256K1 generic-signing flow: submit → recover y-parity from
        either the device-returned digest or our own keccak → format v.
        """
        resp = self._sign_or_raise(
            lambda: self._client.sign_generic(
                signer_path=self._indices,
                payload=preimage,
                curve=LatticeSignCurve.SECP256K1,
                hash_type=LatticeSignHash.KECCAK256,
                encoding_type=encoding,
                decoder_bytes=decoder_bytes,
            )
        )
        digest = resp.digest or keccak(preimage)
        y = recover_y_parity(digest, resp.r, resp.s, resp.pubkey)
        return v_for(y), resp.r, resp.s

    @staticmethod
    def _sign_or_raise(thunk):
        """
        Run a device call, preserving LatticeError so callers can inspect
        response codes; wrap unexpected errors as GridDeviceError.
        """
        try:
            return thunk()
        except (LatticeError, GridDeviceError):
            raise
        except Exception as err:
            raise GridDeviceError(str(err)) from err


# Single per-process registry of GridDeviceClients, keyed by HD path.
@lru_cache(maxsize=None)
def get_device(hd_path: HDAccountPath) -> GridDeviceClient:
    return GridDeviceClient(hd_path)
