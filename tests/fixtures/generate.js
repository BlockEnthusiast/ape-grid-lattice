/*
 * Reference fixture generator.
 *
 * Mirrors the exact algorithms from gridplus-sdk so we can cross-check the
 * Python port against identical bytes produced by the same JS libraries it
 * uses (crc-32, aes-js, elliptic). Writes fixtures.json for Python tests.
 *
 * Usage:
 *   cd tests/fixtures && npm install && node generate.js
 */

const crypto = require("crypto");
const crc32 = require("crc-32");
const aes = require("aes-js");
const elliptic = require("elliptic");
const { RLP } = require("@ethereumjs/rlp");
const EC = new elliptic.ec("p256");

// ---- Constants (mirrors protocol/latticeConstants.ts) ----
const AES_IV = Buffer.from("mysecretpassword", "ascii");
const V1 = 0x01;
const SECURE = 0x02;
const CONNECT = 0x01;
const ENCRYPTED = 0x02;
const PAYLOAD_REQ_CONNECT = 66;
const PAYLOAD_REQ_ENCRYPTED = 1733;
const DATA_REQ_ENCRYPTED = 1728;
const REQ_SIZES = {
  0: 99,    // finalizePairing
  1: 54,    // getAddresses
  3: 1680,  // sign
};

// ---- Reference funcs (mirrors util.ts / secureMessages.ts) ----

function checksum(buf) {
  return crc32.buf(buf) >>> 0;
}

function aes256_encrypt(data, key) {
  const padded = data.length % 16 === 0 ? data : aes.padding.pkcs7.pad(data);
  const cbc = new aes.ModeOfOperation.cbc(key, AES_IV);
  return Buffer.from(cbc.encrypt(padded));
}

function aes256_decrypt(data, key) {
  const cbc = new aes.ModeOfOperation.cbc(key, AES_IV);
  return Buffer.from(cbc.decrypt(data));
}

function getSharedSecret(priv, pub) {
  return Buffer.from(priv.derive(pub.getPublic()).toArray("be", 32));
}

function getEphemeralId(sharedSecret) {
  const hash = crypto.createHash("sha256").update(sharedSecret).digest();
  return parseInt(hash.slice(0, 4).toString("hex"), 16);
}

function serializeSecureRequestMsg(msgId, secureRequestType, payloadData) {
  const isConnect = secureRequestType === CONNECT;
  const payloadLen = isConnect ? PAYLOAD_REQ_CONNECT : PAYLOAD_REQ_ENCRYPTED;
  const msgSz = 8 + payloadLen + 4;
  const msg = Buffer.alloc(msgSz);
  let off = 0;
  msg.writeUInt8(V1, off); off += 1;
  msg.writeUInt8(SECURE, off); off += 1;
  msgId.copy(msg, off); off += 4;
  msg.writeUInt16BE(payloadLen, off); off += 2;
  msg.writeUInt8(secureRequestType, off); off += 1;
  payloadData.copy(msg, off); off += payloadData.length;
  msg.writeUInt32BE(checksum(msg.slice(0, off)), off);
  off += 4;
  return msg;
}

function buildEncryptedPayloadData(data, requestType, sharedSecret) {
  const sz = REQ_SIZES[requestType];
  if (data.length !== sz) throw new Error("bad data size");
  const pre = Buffer.alloc(1 + sz);
  pre[0] = requestType;
  data.copy(pre, 1);
  const cs = checksum(pre);
  const fixed = Buffer.alloc(DATA_REQ_ENCRYPTED);
  pre.copy(fixed, 0);
  fixed.writeUInt32LE(cs, pre.length);
  const enc = aes256_encrypt(fixed, sharedSecret);
  const out = Buffer.alloc(PAYLOAD_REQ_ENCRYPTED - 1);
  out.writeUInt32LE(getEphemeralId(sharedSecret), 0);
  enc.copy(out, 4);
  return out;
}

// Mirrors util.ts#buildSignerPathBuf (LE!)
function buildSignerPathBuf(signerPath) {
  const buf = Buffer.alloc(24);
  buf.writeUInt32LE(signerPath.length, 0);
  for (let i = 0; i < 5; i++) {
    const v = i < signerPath.length ? signerPath[i] >>> 0 : 0;
    buf.writeUInt32LE(v, 4 + 4 * i);
  }
  return buf;
}

// Mirrors genericSigning.ts#buildGenericSigningMsgRequest
function buildGenericSigningRequest({
  signerPath,
  payload,
  curve,
  hashType,
  encoding,
  omitPubkey,
  baseReqSz = 1552,
  baseDataSz = 1519,
  extraDataFrameSz = 1500,
}) {
  const extraDataPayloads = [];
  let dataToCopy = payload;
  if (payload.length > baseDataSz) {
    dataToCopy = payload.slice(0, baseDataSz);
    const overflow = payload.slice(baseDataSz);
    for (let off = 0; off < overflow.length; off += extraDataFrameSz) {
      const frame = overflow.slice(off, off + extraDataFrameSz);
      const sz = Buffer.alloc(4);
      sz.writeUInt32LE(frame.length, 0);
      extraDataPayloads.push(Buffer.concat([sz, frame]));
    }
  }

  const buf = Buffer.alloc(baseReqSz);
  let off = 0;
  buf.writeUInt32LE(encoding, off); off += 4;
  buf.writeUInt8(hashType, off); off += 1;
  buf.writeUInt8(curve, off); off += 1;
  buildSignerPathBuf(signerPath).copy(buf, off); off += 24;
  buf.writeUInt8(omitPubkey ? 1 : 0, off); off += 1;
  buf.writeUInt16LE(payload.length, off); off += 2;
  dataToCopy.copy(buf, off);
  return { base: buf, extraDataPayloads };
}

// Mirrors functions/sign.ts#encodeSignRequest outer envelope
function encodeSignEnvelope({
  schema,
  walletUID,
  reqPayload,
  hasExtraPayloads = 0,
  reqMaxDataSz = 1678,
}) {
  const buf = Buffer.alloc(2 + reqMaxDataSz);
  buf.writeUInt8(hasExtraPayloads, 0);
  buf.writeUInt8(schema, 1);
  walletUID.copy(buf, 2);
  reqPayload.copy(buf, 2 + walletUID.length);
  return buf;
}

function encodeGetAddressesRequest({ walletUID, startPath, n, flag, iterIdx }) {
  const buf = Buffer.alloc(54);
  let off = 0;
  walletUID.copy(buf, off); off += 32;
  buf.writeUInt8(((iterIdx & 0x0f) << 4) | (startPath.length & 0x0f), off); off += 1;
  for (let i = 0; i < 5; i++) {
    const v = i < startPath.length ? startPath[i] : 0;
    buf.writeUInt32BE(v >>> 0, off);
    off += 4;
  }
  buf.writeUInt8(((flag & 0x0f) << 4) | (n & 0x0f), off);
  return buf;
}

function generateAppSecret(a, b, c) {
  const h = crypto.createHash("sha256").update(Buffer.concat([a, b, c])).digest();
  return Buffer.from(h);
}

// ---- Deterministic test inputs ----

const APP_PRIV_HEX =
  "1111111111111111111111111111111111111111111111111111111111111111";
const DEV_PRIV_HEX =
  "2222222222222222222222222222222222222222222222222222222222222222";

const appKp = EC.keyFromPrivate(APP_PRIV_HEX, "hex");
const devKp = EC.keyFromPrivate(DEV_PRIV_HEX, "hex");
const appPubUncompressed = Buffer.from(appKp.getPublic("hex"), "hex");
const devPubUncompressed = Buffer.from(devKp.getPublic("hex"), "hex");

const sharedSecret = getSharedSecret(appKp, devKp);
const msgId = Buffer.from("aabbccdd", "hex");

// Connect frame
const connectData = Buffer.alloc(65);
appPubUncompressed.copy(connectData, 0);
const connectFrame = serializeSecureRequestMsg(msgId, CONNECT, connectData);

// Encrypted finalizePairing frame
const pairData = Buffer.alloc(99);
crypto.randomFillSync = () => {}; // ensure determinism via our fixed input
// Use an all-zeros pairData, not signing here; just checking framing / encryption bytes.
const encPayload = buildEncryptedPayloadData(pairData, 0, sharedSecret);
const encFrame = serializeSecureRequestMsg(msgId, ENCRYPTED, encPayload);

// getAddresses encoded data
const walletUID = Buffer.from(
  "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
  "hex"
);
const getAddrData = encodeGetAddressesRequest({
  walletUID,
  startPath: [
    (44 | 0x80000000) >>> 0,
    (60 | 0x80000000) >>> 0,
    (0 | 0x80000000) >>> 0,
    0,
    0,
  ],
  n: 1,
  flag: 0,
  iterIdx: 0,
});

// AES round-trip
const aesPlain = Buffer.from("hello lattice world, this is a test!", "utf8");
const aesCipher = aes256_encrypt(aesPlain, sharedSecret);

// CRC
const crcSample = Buffer.from("the quick brown fox", "utf8");

// generateAppSecret (for pair digest)
const pairNameBuf = Buffer.alloc(25);
pairNameBuf.write("ape-grid");
const pairSecret = Buffer.from("ABCDEFGH");
const pairDigest = generateAppSecret(appPubUncompressed, pairNameBuf, pairSecret);

// Sign fixtures: generic signing request (personal_sign-like) + envelope
const signerPath = [
  (44 | 0x80000000) >>> 0,
  (60 | 0x80000000) >>> 0,
  (0 | 0x80000000) >>> 0,
  0,
  0,
];
const signerPathBuf = buildSignerPathBuf(signerPath);

const personalMsg = Buffer.from("hello lattice", "utf8");
const { base: genericReq } = buildGenericSigningRequest({
  signerPath,
  payload: personalMsg,
  curve: 0,       // SECP256K1
  hashType: 1,    // KECCAK256
  encoding: 1,    // NONE
  omitPubkey: false,
});

// ---- EVM calldata decoder reference (port of evm.ts parseCanonicalName) ----
const EVM_TYPES = [
  null, "address", "bool", "uint", "int", "bytes", "string", "tuple", "nestedDef",
];

function parseArrayDims(s) {
  const dims = [];
  while (s.endsWith("]")) {
    const open = s.lastIndexOf("[");
    const inner = s.slice(open + 1, -1);
    dims.unshift(inner === "" ? 0 : parseInt(inner));
    s = s.slice(0, open);
  }
  return { base: s, dims };
}

function parseBasicType(typeStr) {
  const { base, dims } = parseArrayDims(typeStr);
  for (let i = 1; i < EVM_TYPES.length; i++) {
    const name = EVM_TYPES[i];
    if (name === "tuple" || name === "nestedDef") continue;
    if (base.startsWith(name)) {
      const tail = base.slice(name.length);
      if (tail && !/^\d+$/.test(tail)) continue;
      let szBytes = 0;
      if (/^\d+$/.test(tail)) {
        const n = parseInt(tail);
        szBytes = (name === "uint" || name === "int") ? n / 8 : n;
      }
      return { typeIdx: i, szBytes, arraySzs: dims };
    }
  }
  throw new Error("unknown type " + typeStr);
}

function encodeEvmDecoder(canonicalName) {
  const op = canonicalName.indexOf("(");
  const cp = canonicalName.lastIndexOf(")");
  const funcName = canonicalName.slice(0, op);
  const inside = canonicalName.slice(op + 1, cp);
  const params = inside === "" ? [] : inside.split(",").map((s) => s.trim());

  function toRlp(x) {
    if (typeof x === "string") return Buffer.from(x, "utf8");
    if (typeof x === "number") {
      if (x === 0) return Uint8Array.from([]);
      let h = x.toString(16);
      if (h.length % 2) h = "0" + h;
      return Uint8Array.from(Buffer.from(h, "hex"));
    }
    if (Array.isArray(x)) return x.map(toRlp);
    throw new Error("bad type");
  }

  const def = [funcName];
  params.forEach((t, i) => {
    const { typeIdx, szBytes, arraySzs } = parseBasicType(t);
    def.push([`#${i + 1}`, typeIdx, szBytes, arraySzs]);
  });
  return Buffer.from(RLP.encode(toRlp(def)));
}

const decoderTransfer = encodeEvmDecoder("transfer(address,uint256)");
const decoderApprove = encodeEvmDecoder("approve(address,uint256)");
const decoderSwap = encodeEvmDecoder(
  "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)"
);
const decoderBytes32 = encodeEvmDecoder("foo(bytes32,bool,int128)");

// Multi-frame: 2200-byte payload exceeds baseDataSz (1519) but fits within
// baseDataSz + 1*extraDataFrameSz (3019). Should produce one extra frame.
const bigPayload = Buffer.alloc(2200);
for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = i & 0xff;
const bigReq = buildGenericSigningRequest({
  signerPath,
  payload: bigPayload,
  curve: 0,
  hashType: 1,
  encoding: 4, // EVM
  omitPubkey: false,
});

const signEnvelope = encodeSignEnvelope({
  schema: 5,      // generic
  walletUID,
  reqPayload: genericReq,
});

// ---- Tx preimage fixtures (legacy + EIP-1559) ----

function hex(n) {
  // RLP encodes numbers as minimal big-endian bytes (0 -> empty).
  if (n === 0 || n === 0n) return Uint8Array.from([]);
  let h = (typeof n === "bigint" ? n : BigInt(n)).toString(16);
  if (h.length % 2) h = "0" + h;
  return Uint8Array.from(Buffer.from(h, "hex"));
}
function addrBytes(a) { return Uint8Array.from(Buffer.from(a.slice(2), "hex")); }

// Synthetic recipient — never use a real address in checked-in fixtures.
const TO = "0x000000000000000000000000000000000000dead";

// Legacy (EIP-155): rlp([nonce, gasPrice, gas, to, value, data, chainId, 0, 0])
const legacyFields = [
  hex(0),               // nonce
  hex(1_000_000_000),   // gasPrice
  hex(21000),           // gas
  addrBytes(TO),
  hex(0),               // value
  Uint8Array.from([]),  // data
  hex(1),               // chainId
  hex(0),               // r placeholder
  hex(0),               // s placeholder
];
const legacyPreimage = Buffer.from(RLP.encode(legacyFields));

// EIP-1559: 0x02 || rlp([chainId, nonce, maxPrio, maxFee, gas, to, value, data, accessList])
const dynFields = [
  hex(1),
  hex(0),
  hex(1_000_000_000),
  hex(2_000_000_000),
  hex(21000),
  addrBytes(TO),
  hex(0),
  Uint8Array.from([]),
  [], // empty access list
];
const dynPreimage = Buffer.concat([
  Buffer.from([0x02]),
  Buffer.from(RLP.encode(dynFields)),
]);

// EIP-2930: 0x01 || rlp([chainId, nonce, gasPrice, gas, to, value, data, accessList])
const aclAddr = "0x000000000000000000000000000000000000beef";
const accessListEntry = [
  addrBytes(aclAddr),
  [
    Uint8Array.from(Buffer.from("00".repeat(32), "hex")),
    Uint8Array.from(Buffer.from(("00".repeat(31) + "01"), "hex")),
  ],
];
const acl2930Fields = [
  hex(1),
  hex(0),
  hex(1_000_000_000),
  hex(21000),
  addrBytes(TO),
  hex(0),
  Uint8Array.from([]),
  [accessListEntry],
];
const acl2930Preimage = Buffer.concat([
  Buffer.from([0x01]),
  Buffer.from(RLP.encode(acl2930Fields)),
]);

// EIP-7702 (set code): 0x04 || rlp([chainId, nonce, maxPrio, maxFee, gas, to,
//   value, data, accessList, authorizationList]).
// authorizationList items: [chainId, address, nonce, yParity, r, s].
const authAddr = "0x0000000000000000000000000000000000000001";
const authEntry = [
  hex(1),            // chainId
  addrBytes(authAddr),
  hex(0),            // nonce
  hex(0),            // yParity
  hex(1),            // r
  hex(1),            // s
];
const setCodeFields = [
  hex(1),
  hex(0),
  hex(1_000_000_000),
  hex(2_000_000_000),
  hex(21000),
  addrBytes("0x" + "00".repeat(20)),
  hex(0),
  Uint8Array.from([]),
  [],                // empty access list
  [authEntry],       // single authorization
];
const setCodePreimage = Buffer.concat([
  Buffer.from([0x04]),
  Buffer.from(RLP.encode(setCodeFields)),
]);

// DER signature sample generated by elliptic (secp256k1) for parser parity
const SECP = new elliptic.ec("secp256k1");
const secpKey = SECP.keyFromPrivate(
  "3333333333333333333333333333333333333333333333333333333333333333",
  "hex"
);
const secpDigest = crypto
  .createHash("sha256")
  .update(Buffer.from("der-parity-sample"))
  .digest();
const secpSig = secpKey.sign(secpDigest, { canonical: true });
const derSample = Buffer.from(secpSig.toDER());
const derSampleR = Buffer.from(secpSig.r.toArray("be", 32));
const derSampleS = Buffer.from(secpSig.s.toArray("be", 32));

const fixtures = {
  app_priv_hex: APP_PRIV_HEX,
  dev_priv_hex: DEV_PRIV_HEX,
  app_pub_uncompressed_hex: appPubUncompressed.toString("hex"),
  dev_pub_uncompressed_hex: devPubUncompressed.toString("hex"),
  shared_secret_hex: sharedSecret.toString("hex"),
  ephemeral_id: getEphemeralId(sharedSecret),
  msg_id_hex: msgId.toString("hex"),
  connect_frame_hex: connectFrame.toString("hex"),
  encrypted_frame_zero_pair_hex: encFrame.toString("hex"),
  encrypted_payload_data_hex: encPayload.toString("hex"),
  get_addresses_payload_hex: getAddrData.toString("hex"),
  wallet_uid_hex: walletUID.toString("hex"),
  aes_plain_hex: aesPlain.toString("hex"),
  aes_cipher_hex: aesCipher.toString("hex"),
  crc_sample_hex: crcSample.toString("hex"),
  crc_sample_value: checksum(crcSample),
  pair_name_buf_hex: pairNameBuf.toString("hex"),
  pair_secret: pairSecret.toString("utf8"),
  pair_digest_hex: pairDigest.toString("hex"),
  signer_path: signerPath,
  signer_path_buf_hex: signerPathBuf.toString("hex"),
  personal_msg_hex: personalMsg.toString("hex"),
  generic_signing_req_hex: genericReq.toString("hex"),
  big_payload_hex: bigPayload.toString("hex"),
  big_base_req_hex: bigReq.base.toString("hex"),
  big_extra_payloads_hex: bigReq.extraDataPayloads.map((b) => b.toString("hex")),
  decoder_transfer_hex: decoderTransfer.toString("hex"),
  decoder_approve_hex: decoderApprove.toString("hex"),
  decoder_swap_hex: decoderSwap.toString("hex"),
  decoder_bytes32_hex: decoderBytes32.toString("hex"),
  sign_envelope_hex: signEnvelope.toString("hex"),
  der_sample_hex: derSample.toString("hex"),
  der_sample_r_hex: derSampleR.toString("hex"),
  der_sample_s_hex: derSampleS.toString("hex"),
  tx_to: TO,
  legacy_preimage_hex: legacyPreimage.toString("hex"),
  dyn_fee_preimage_hex: dynPreimage.toString("hex"),
  acl_address: aclAddr,
  acl_2930_preimage_hex: acl2930Preimage.toString("hex"),
  set_code_preimage_hex: setCodePreimage.toString("hex"),
  set_code_auth_address: authAddr,
};

const fs = require("fs");
fs.writeFileSync(
  __dirname + "/fixtures.json",
  JSON.stringify(fixtures, null, 2)
);
console.log("wrote fixtures.json");
