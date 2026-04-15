"""
Wire-level constants ported from gridplus-sdk:
  packages/types/src/protocol.ts
  packages/sdk/src/protocol/latticeConstants.ts
"""


class LatticeProtocolVersion:
    V1 = 0x01


class LatticeMsgType:
    RESPONSE = 0x00
    SECURE = 0x02


class LatticeSecureMsgType:
    CONNECT = 0x01
    ENCRYPTED = 0x02


class LatticeSecureEncryptedRequestType:
    FINALIZE_PAIRING = 0
    GET_ADDRESSES = 1
    SIGN = 3
    GET_WALLETS = 4
    GET_KV_RECORDS = 7
    ADD_KV_RECORDS = 8
    REMOVE_KV_RECORDS = 9
    FETCH_ENCRYPTED_DATA = 12
    TEST = 13
    EVENT = 14


class LatticeResponseCode:
    SUCCESS = 0x00
    INVALID_MSG = 0x80
    UNSUPPORTED_VERSION = 0x81
    DEVICE_BUSY = 0x82
    USER_TIMEOUT = 0x83
    USER_DECLINED = 0x84
    PAIR_FAILED = 0x85
    PAIR_DISABLED = 0x86
    PERMISSION_DISABLED = 0x87
    INTERNAL_ERROR = 0x88
    GCE_TIMEOUT = 0x89
    WRONG_WALLET = 0x8A
    DEVICE_LOCKED = 0x8B
    DISABLED = 0x8C
    ALREADY = 0x8D
    INVALID_EPHEM_ID = 0x8E


RESPONSE_MESSAGES = {
    LatticeResponseCode.SUCCESS: "",
    LatticeResponseCode.INVALID_MSG: "Invalid Request",
    LatticeResponseCode.UNSUPPORTED_VERSION: "Unsupported Version",
    LatticeResponseCode.DEVICE_BUSY: "Device Busy",
    LatticeResponseCode.USER_TIMEOUT: "Timeout waiting for user",
    LatticeResponseCode.USER_DECLINED: "Request declined by user",
    LatticeResponseCode.PAIR_FAILED: "Pairing failed",
    LatticeResponseCode.PAIR_DISABLED: "Pairing is currently disabled",
    LatticeResponseCode.PERMISSION_DISABLED: "Automated signing is currently disabled",
    LatticeResponseCode.INTERNAL_ERROR: "Device Error",
    LatticeResponseCode.GCE_TIMEOUT: "Device Timeout",
    LatticeResponseCode.WRONG_WALLET: "Active wallet does not match request",
    LatticeResponseCode.DEVICE_LOCKED: "Device Locked",
    LatticeResponseCode.DISABLED: "Feature Disabled",
    LatticeResponseCode.ALREADY: "Record already exists on device",
    LatticeResponseCode.INVALID_EPHEM_ID: "Request failed - needs resync",
}


class LatticeGetAddressesFlag:
    NONE = 0
    SECP256K1_PUBKEY = 3
    ED25519_PUBKEY = 4
    BLS12_381_PUBKEY = 5
    SECP256K1_XPUB = 6


class LatticeSignSchema:
    BITCOIN = 0
    ETHEREUM = 1  # deprecated
    ETHEREUM_MSG = 3
    EXTRA_DATA = 4
    GENERIC = 5


class LatticeSignHash:
    NONE = 0
    KECCAK256 = 1
    SHA256 = 2
    SHA512HALF = 3


class LatticeSignCurve:
    SECP256K1 = 0
    ED25519 = 1
    BLS12_381 = 2


class LatticeSignEncoding:
    NONE = 1
    SOLANA = 2
    COSMOS = 3
    EVM = 4
    ETH_DEPOSIT = 5
    EIP7702_AUTH = 6
    EIP7702_AUTH_LIST = 7
    XRP = 8


# Static AES-256-CBC IV used by Lattice firmware (per-message keys derived from
# fresh ephemeral ECDH, so a static IV is acceptable within this protocol).
AES_IV = bytes(
    [0x6D, 0x79, 0x73, 0x65, 0x63, 0x72, 0x65, 0x74,
     0x70, 0x61, 0x73, 0x73, 0x77, 0x6F, 0x72, 0x64]
)
assert AES_IV == b"mysecretpassword"

ADDR_STR_LEN = 129


class PairingStatus:
    NOT_PAIRED = 0x00
    PAIRED = 0x01


# Message sizes (mirrors ProtocolConstants.msgSizes.secure)
HEADER_SIZE = 8
CHECKSUM_SIZE = 4

PAYLOAD_REQ_CONNECT = 66          # requestType(1) + pubkey(65)
PAYLOAD_REQ_ENCRYPTED = 1733      # requestType(1) + ephemeralId(4) + encData(1728)
PAYLOAD_RESP_CONNECT = 215
PAYLOAD_RESP_ENCRYPTED = 3457

DATA_REQ_CONNECT = 65
DATA_REQ_ENCRYPTED = 1728

# Per-request encrypted data sizes
REQUEST_DATA_SIZES = {
    LatticeSecureEncryptedRequestType.FINALIZE_PAIRING: 99,
    LatticeSecureEncryptedRequestType.GET_ADDRESSES: 54,
    LatticeSecureEncryptedRequestType.SIGN: 1680,
    LatticeSecureEncryptedRequestType.GET_WALLETS: 0,
    LatticeSecureEncryptedRequestType.GET_KV_RECORDS: 9,
    LatticeSecureEncryptedRequestType.ADD_KV_RECORDS: 1391,
    LatticeSecureEncryptedRequestType.REMOVE_KV_RECORDS: 405,
    LatticeSecureEncryptedRequestType.FETCH_ENCRYPTED_DATA: 1025,
    LatticeSecureEncryptedRequestType.TEST: 506,
    LatticeSecureEncryptedRequestType.EVENT: 1722,
}

# Per-response decrypted data sizes
RESPONSE_DATA_SIZES = {
    LatticeSecureEncryptedRequestType.FINALIZE_PAIRING: 0,
    LatticeSecureEncryptedRequestType.GET_ADDRESSES: 1290,
    LatticeSecureEncryptedRequestType.SIGN: 1090,
    LatticeSecureEncryptedRequestType.GET_WALLETS: 142,
    LatticeSecureEncryptedRequestType.GET_KV_RECORDS: 1395,
    LatticeSecureEncryptedRequestType.ADD_KV_RECORDS: 0,
    LatticeSecureEncryptedRequestType.REMOVE_KV_RECORDS: 0,
    LatticeSecureEncryptedRequestType.FETCH_ENCRYPTED_DATA: 1608,
    LatticeSecureEncryptedRequestType.TEST: 1646,
    LatticeSecureEncryptedRequestType.EVENT: 1,
}

EPHEMERAL_PUB_SIZE = 65     # P-256 uncompressed point
DER_SIG_PADDED_SIZE = 74
MSG_ID_LEN = 4
HARDENED_OFFSET = 0x80000000

DEFAULT_BASE_URL = "https://signing.gridpl.us"
DEFAULT_APP_NAME = "ape-grid"
