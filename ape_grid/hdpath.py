import struct
from typing import Optional


class HDPath:
    def __init__(self, path: str):
        path = path.rstrip("/")
        if not path.startswith("m/"):
            raise ValueError(f"HD path must start with 'm/', got: {path}")
        self.path = path

    def __str__(self) -> str:
        return self.path

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.path}>"


class HDAccountPath(HDPath):
    def as_bytes(self) -> bytes:
        indices = self.path.split("/")[1:]
        result = struct.pack(">B", len(indices))
        for index in indices:
            hardened = index.endswith("'")
            value = int(index.rstrip("'"))
            if hardened:
                value |= 0x80000000
            result += struct.pack(">I", value)
        return result


class HDBasePath(HDPath):
    DEFAULT = "m/44'/60'/{x}'/0/0"

    def __init__(self, base_path: Optional[str] = None):
        base_path = base_path or self.DEFAULT
        if "{x}" not in base_path:
            raise ValueError("HD base path must include '{x}' placeholder.")
        # validate prefix
        super().__init__(base_path.replace("{x}", "0"))
        self.base_path = base_path.rstrip("/")

    def get_account_path(self, account_id: int) -> HDAccountPath:
        return HDAccountPath(self.base_path.format(x=account_id))

    def __str__(self) -> str:
        return self.base_path
