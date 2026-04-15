import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Optional

import rich
from ape.api import AccountAPI, AccountContainerAPI, TransactionAPI
from ape.types import AddressType, MessageSignature, TransactionSignature
from ape_ethereum.transactions import DynamicFeeTransaction, StaticFeeTransaction
from eip712 import EIP712Message
from eth_account.messages import SignableMessage, encode_defunct
from eth_pydantic_types import HexBytes
from eth_utils import is_0x_prefixed, to_bytes

from ape_grid.client import GridDeviceClient, get_device
from ape_grid.exceptions import GridDeviceError, GridSigningError
from ape_grid.hdpath import HDAccountPath


def _to_bytes(val) -> bytes:
    if val is None:
        return b""
    elif isinstance(val, str) and is_0x_prefixed(val):
        return to_bytes(hexstr=val)
    elif isinstance(val, str):
        return to_bytes(text=val)
    elif isinstance(val, HexBytes):
        return bytes(val)
    else:
        return to_bytes(val)


class AccountContainer(AccountContainerAPI):
    name: str = "grid"

    @property
    def accounts(self) -> Iterator[AccountAPI]:
        for account_file in self._account_files:
            yield GridAccount(container=self, account_file_path=account_file)

    def __setitem__(self, address: AddressType, account: AccountAPI):
        raise NotImplementedError()

    def __delitem__(self, address: AddressType):
        raise NotImplementedError()

    @property
    def _account_files(self) -> Iterator[Path]:
        return self.data_folder.glob("*.json")

    @property
    def aliases(self) -> Iterator[str]:
        for p in self._account_files:
            yield p.stem

    def __len__(self) -> int:
        return len([*self._account_files])

    def save_account(self, alias: str, address: str, hd_path: str):
        """
        Save a new Grid account to your ape configuration.
        """
        account_data = {"address": address, "hdpath": hd_path}
        path = self.data_folder.joinpath(f"{alias}.json")
        path.write_text(json.dumps(account_data))

    def delete_account(self, alias: str):
        path = self.data_folder.joinpath(f"{alias}.json")
        path.unlink(missing_ok=True)


def _echo_object_to_sign(obj: Any):
    if isinstance(obj, EIP712Message):
        rich.print(obj)
        _, domain_hash, message_hash = obj.signable_message
        rich.print(f"Domain Hash: 0x{domain_hash.hex().upper()}")
        rich.print(f"Message Hash: 0x{message_hash.hex().upper()}")
    else:
        # TransactionAPI.__str__ triggers contract-type lookups that require a
        # connected provider. Fall back to repr() when that's not available.
        try:
            rich.print(str(obj))
        except Exception:
            rich.print(repr(obj))

    rich.print("\nPlease follow the prompts on your Grid device.\n")


class GridAccount(AccountAPI):
    account_file_path: Path

    @property
    def alias(self) -> str:
        return self.account_file_path.stem

    @property
    def _client(self) -> GridDeviceClient:
        return get_device(self.hdpath)

    @property
    def address(self) -> AddressType:
        ecosystem = self.network_manager.get_ecosystem("ethereum")
        return ecosystem.decode_address(self.account_file["address"])

    @property
    def hdpath(self) -> HDAccountPath:
        return HDAccountPath(self.account_file["hdpath"])

    @property
    def account_file(self) -> dict:
        return json.loads(self.account_file_path.read_text())

    def sign_message(self, msg: Any, **signer_options) -> Optional[MessageSignature]:
        use_eip712_package = isinstance(msg, EIP712Message)
        use_eip712 = use_eip712_package

        if isinstance(msg, str):
            msg_to_sign = encode_defunct(text=msg)
        elif isinstance(msg, int):
            msg_to_sign = encode_defunct(hexstr=HexBytes(msg).hex())
        elif isinstance(msg, bytes):
            msg_to_sign = encode_defunct(primitive=msg)
        elif use_eip712_package:
            msg_to_sign = msg.signable_message
        elif isinstance(msg, dict):
            # Raw EIP-712 typed data dict ({"types", "domain", "primaryType",
            # "message"}). Convert to a SignableMessage via eth_account.
            from eth_account.messages import encode_typed_data

            msg_to_sign = encode_typed_data(full_message=msg)
            use_eip712 = True
        elif isinstance(msg, SignableMessage):
            if msg.version == b"\x01":
                use_eip712 = True
            elif msg.version != b"E":
                try:
                    version_str = msg.version.decode("utf8")
                except Exception:
                    version_str = HexBytes(msg.version).hex()
                raise GridSigningError(
                    f"Unsupported message-signing specification, (version={version_str})."
                )
            msg_to_sign = msg
        else:
            type_name = getattr(type(msg), "__name__", "<UnknownType>")
            raise GridSigningError(f"Cannot sign messages of type '{type_name}'.")

        _echo_object_to_sign(msg)

        try:
            if use_eip712:
                header = HexBytes(msg_to_sign.header)
                body = HexBytes(msg_to_sign.body)
                signed_msg = self._client.sign_typed_data(header, body)
            else:
                signed_msg = self._client.sign_message(msg_to_sign.body)
        except GridDeviceError:
            return None

        v, r, s = signed_msg
        return MessageSignature(v=v, r=HexBytes(r), s=HexBytes(s))

    def sign_transaction(self, txn: TransactionAPI, **kwargs) -> Optional[TransactionAPI]:
        # Convert ape's TransactionAPI to the eth_account-shaped dict our
        # GridDeviceClient.sign_transaction expects.
        data = bytes(txn.data) if txn.data else b""

        tx_dict: dict = {
            "nonce": txn.nonce,
            "gas": txn.gas_limit,
            "value": txn.value,
            "data": data,
            "chainId": txn.chain_id,
        }
        # Contract creation txs have no receiver — eth_account accepts either
        # an empty `to` field or omitting the key entirely. Omitting is safest
        # (avoids type coercion issues). Regular sends set the address.
        if txn.receiver:
            tx_dict["to"] = txn.receiver
        else:
            tx_dict["to"] = b""

        if isinstance(txn, DynamicFeeTransaction):
            tx_dict["type"] = 2
            tx_dict["maxFeePerGas"] = txn.max_fee
            tx_dict["maxPriorityFeePerGas"] = txn.max_priority_fee
            tx_dict["accessList"] = (
                [
                    {"address": ls.address, "storageKeys": list(ls.storage_keys)}
                    for ls in txn.access_list
                ]
                if txn.access_list
                else []
            )
        elif isinstance(txn, StaticFeeTransaction):
            tx_dict["gasPrice"] = txn.gas_price
        else:
            raise TypeError(type(txn))

        _echo_object_to_sign(txn)

        try:
            v, r, s = self._client.sign_transaction(tx_dict)
        except GridDeviceError:
            return None

        txn.signature = TransactionSignature(v=v, r=HexBytes(r), s=HexBytes(s))
        return txn
