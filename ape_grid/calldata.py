"""
EVM ABI → Lattice calldata decoder.

Ported from gridplus-sdk/packages/sdk/src/calldata/evm.ts (parseCanonicalName,
parseTypeStr, parseParamDef). The output is the RLP-encoded "def" structure
the Lattice firmware interprets to display calldata in human-readable form.

Scope: basic types (address, bool, uint<N>, int<N>, bytes<N>, bytes, string)
plus 1-D arrays (T[], T[N]). Tuples and nested arrays raise NotImplementedError.

Security note: the decoder is a *display hint* only. The device implicitly
verifies the parameter LAYOUT (mismatched types yield decoding errors) but
it does NOT verify the function NAME or parameter labels — these are taken
at face value from whatever you provide. Source ABIs from trusted places
(your own compiled contracts, verified registries) only.
"""

from typing import Any

import rlp as _rlp
from eth_utils import keccak


# Index 0 is null per gridplus-sdk; the device reads typeIdx >= 1.
EVM_TYPES = [
    None,
    "address",
    "bool",
    "uint",
    "int",
    "bytes",
    "string",
    "tuple",
    "nestedDef",
]


def function_selector(canonical_name: str) -> bytes:
    """4-byte keccak-256 selector of a canonical function signature."""
    return keccak(canonical_name.encode())[:4]


def _parse_array_dims(type_str: str) -> tuple[str, list[int]]:
    """Strip trailing array brackets. Returns (base_type, dims_outer_to_inner)."""
    dims: list[int] = []
    while type_str.endswith("]"):
        open_b = type_str.rfind("[")
        if open_b < 0:
            raise ValueError(f"Malformed array type: {type_str}")
        inner = type_str[open_b + 1 : -1]
        dims.insert(0, int(inner) if inner else 0)
        type_str = type_str[:open_b]
    return type_str, dims


def _parse_basic_type(type_str: str) -> tuple[int, int, list[int]]:
    """
    Parse a non-tuple type like 'uint256', 'address', 'bytes32', 'uint[]'.
    Returns (type_idx, sz_bytes, array_szs).
    """
    base, dims = _parse_array_dims(type_str)
    # Iterate the EVM_TYPES list explicitly to preserve gridplus-sdk's order
    # (address, bool, uint, int, bytes, string) — ordering matters because
    # 'int' is a suffix of 'uint' and 'bytes' is a prefix of nothing else.
    for idx, name in enumerate(EVM_TYPES):
        if not name or name in ("tuple", "nestedDef"):
            continue
        if base.startswith(name):
            tail = base[len(name) :]
            if tail and not tail.isdigit():
                continue  # e.g. "address" must not match "addressFoo"
            sz_bytes = 0
            if tail.isdigit():
                bits_or_bytes = int(tail)
                # uint<bits>, int<bits> use bits; bytes<N> uses N directly.
                if name in ("uint", "int"):
                    if bits_or_bytes % 8 != 0 or bits_or_bytes > 256:
                        raise ValueError(f"Bad int width: {type_str}")
                    sz_bytes = bits_or_bytes // 8
                elif name == "bytes":
                    if bits_or_bytes < 1 or bits_or_bytes > 32:
                        raise ValueError(f"Bad bytes size: {type_str}")
                    sz_bytes = bits_or_bytes
                else:
                    raise ValueError(f"Type does not take size: {type_str}")
            return idx, sz_bytes, dims
    raise ValueError(f"Unknown EVM type: {type_str}")


def _split_top_level_params(inside: str) -> list[str]:
    """Split 'a,b,(c,d),e' on commas at depth 0."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(inside):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(inside[start:i])
            start = i + 1
    if start <= len(inside):
        out.append(inside[start:])
    return [s.strip() for s in out if s.strip()]


def parse_canonical(canonical_name: str) -> list:
    """
    Parse 'funcName(t1,t2,...)' → [funcName, [paramName, typeIdx, szBytes, arraySzs], ...].

    Tuples are NOT supported in this version (no '(' allowed inside the param list).
    """
    op = canonical_name.index("(")
    cp = canonical_name.rindex(")")
    func_name = canonical_name[:op]
    inside = canonical_name[op + 1 : cp]
    if "(" in inside:
        raise NotImplementedError(
            f"Tuple parameters are not yet supported: {canonical_name!r}"
        )
    params = _split_top_level_params(inside)
    def_list: list = [func_name]
    for i, type_str in enumerate(params):
        type_idx, sz_bytes, array_szs = _parse_basic_type(type_str)
        def_list.append([f"#{i + 1}", type_idx, sz_bytes, array_szs])
    return def_list


def encode_evm_decoder(canonical_name: str) -> bytes:
    """Build the RLP-encoded decoder bytes for a canonical function signature."""
    return bytes(_rlp.encode(_to_rlp(parse_canonical(canonical_name))))


def _to_rlp(item: Any) -> Any:
    """Convert mixed Python types into RLP-friendly form (bytes / list)."""
    if isinstance(item, str):
        return item.encode("utf-8")
    if isinstance(item, int):
        if item == 0:
            return b""
        return item.to_bytes((item.bit_length() + 7) // 8, "big")
    if isinstance(item, list):
        return [_to_rlp(x) for x in item]
    raise TypeError(type(item))
