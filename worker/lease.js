// Lease verification and signing for Cloudflare Workers (and Node 22+ tests).
// Zero dependencies: uses standard Web Crypto API (Ed25519, X25519, HKDF-SHA256, AES-256-GCM, SHA-256).
// Wire format matches audio-translates/security-core/src/lease.rs and admin-system-server/billing-gateway/lease_authority.py.

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const INFO = ENC.encode("audio-content-key-v1");
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const ID_RE = /^[a-zA-Z0-9_-]{1,80}$/;
const PUBKEY_RE = /^[A-Za-z0-9_-]{43}$/;
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const DEVICE_CODE_RE = /^[0-9a-f]{16}$/;
const REQUIRED_LICENSE_FIELDS = [
  "activated_at", "customer_id", "entitlement_id", "expires_at",
  "issued_at", "key_version", "license_id", "machine_id", "product_id", "sequence",
];

export class LeaseHttpError extends Error {
  constructor(code, status = 403) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

export function b64urlEncode(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(text) {
  if (typeof text !== "string" || text.length > 32768 || !/^[A-Za-z0-9_-]*$/.test(text)) {
    throw new Error("INVALID_BASE64URL");
  }
  const pad = "=".repeat((4 - (text.length % 4)) % 4);
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("INVALID_HEX");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, "0");
  return out;
}

/** Canonical JSON matching Python json.dumps(..., sort_keys=True, separators=(',', ':'), ensure_ascii=True) and Rust license::canonical. */
export function canonicalString(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("NON_FINITE_NUMBER");
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value).replace(/[^\x00-\x7f]/g, (ch) => {
      let esc = "";
      for (let i = 0; i < ch.length; i++) esc += "\\u" + ch.charCodeAt(i).toString(16).padStart(4, "0");
      return esc;
    });
  }
  if (Array.isArray(value)) return "[" + value.map(canonicalString).join(",") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return "{" + keys.map((k) => canonicalString(k) + ":" + canonicalString(value[k])).join(",") + "}";
  }
  throw new Error("UNSUPPORTED_JSON_TYPE");
}

export function canonicalBytes(value) {
  return ENC.encode(canonicalString(value));
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function verifyEd25519(publicB64, domain, value, sigB64) {
  const pubRaw = b64urlDecode(publicB64);
  const sigRaw = b64urlDecode(sigB64);
  if (pubRaw.length !== 32 || sigRaw.length !== 64) return false;
  const key = await crypto.subtle.importKey("raw", pubRaw, { name: "Ed25519" }, false, ["verify"]);
  const msg = concatBytes(ENC.encode(domain + "\0"), canonicalBytes(value));
  return crypto.subtle.verify({ name: "Ed25519" }, key, sigRaw, msg);
}

async function signEd25519(privateHex, domain, value) {
  const seed = hexToBytes(privateHex);
  if (seed.length !== 32) throw new Error("INVALID_SIGNER_KEY");
  const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, seed);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  const msg = concatBytes(ENC.encode(domain + "\0"), canonicalBytes(value));
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, msg);
  return b64urlEncode(new Uint8Array(sig));
}

async function wrapContentKey(contentKeyHex, machinePublicB64) {
  const contentBytes = hexToBytes(contentKeyHex);
  if (contentBytes.length !== 32) throw new Error("INVALID_CONTENT_KEY");
  const peerRaw = b64urlDecode(machinePublicB64);
  if (peerRaw.length !== 32) throw new LeaseHttpError("INVALID_MACHINE_PUBKEY", 400);

  const ephemeral = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const ephPubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const peerKey = await crypto.subtle.importKey("raw", peerRaw, { name: "X25519" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: peerKey }, ephemeral.privateKey, 256);

  const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: INFO }, aesKey, contentBytes);
  return { eph: b64urlEncode(ephPubRaw), nonce: b64urlEncode(nonce), ct: b64urlEncode(new Uint8Array(ct)) };
}

/** First 16 hex characters of SHA-256(machine_id.trim().toLowerCase()), matching paid_until.py:device_code. */
export async function deviceCode(machineId) {
  const digest = await crypto.subtle.digest("SHA-256", ENC.encode(String(machineId).trim().toLowerCase()));
  return bytesToHex(new Uint8Array(digest)).slice(0, 16);
}

/** Verify the app's signed license token (Authorization: License <token>). Returns the signed payload. */
export async function verifyLicense(token, roots, nowMs = Date.now()) {
  let envelope;
  try {
    envelope = JSON.parse(DEC.decode(b64urlDecode(token)));
  } catch {
    throw new LeaseHttpError("INVALID", 403);
  }
  if (!envelope || typeof envelope !== "object" || envelope.scheme !== "ed25519-v1") {
    throw new LeaseHttpError("INVALID", 403);
  }
  const envKeys = Object.keys(envelope).sort().join(",");
  if (envKeys !== "certificate,payload,scheme,signature") throw new LeaseHttpError("INVALID", 403);

  const cert = envelope.certificate?.payload;
  const certSig = envelope.certificate?.signature;
  const payload = envelope.payload;
  if (!cert || typeof cert !== "object" || typeof certSig !== "string" || !payload || typeof payload !== "object") {
    throw new LeaseHttpError("INVALID", 403);
  }
  const product = cert.product_id;
  if (typeof product !== "string" || !roots || typeof roots[product] !== "string") {
    throw new LeaseHttpError("PRODUCT_NOT_ENABLED", 403);
  }
  const certOk = await verifyEd25519(roots[product], "product-signing-key-v1", cert, certSig).catch(() => false);
  if (!certOk) throw new LeaseHttpError("INVALID", 403);

  const payloadOk = await verifyEd25519(cert.public_key, "machine-license-v1", payload, envelope.signature).catch(() => false);
  if (!payloadOk) throw new LeaseHttpError("INVALID", 403);

  const pKeys = Object.keys(payload).sort();
  if (pKeys.length !== REQUIRED_LICENSE_FIELDS.length || pKeys.some((k, i) => k !== REQUIRED_LICENSE_FIELDS[i])) {
    throw new LeaseHttpError("WRONG_PRODUCT", 403);
  }
  if (payload.product_id !== product) throw new LeaseHttpError("WRONG_PRODUCT", 403);
  if (payload.key_version !== cert.key_version) throw new LeaseHttpError("INVALID", 403);
  for (const field of ["license_id", "entitlement_id", "customer_id"]) {
    if (typeof payload[field] !== "string" || !ID_RE.test(payload[field])) throw new LeaseHttpError("INVALID", 403);
  }
  const expiresMs = Date.parse(payload.expires_at);
  if (!Number.isFinite(expiresMs)) throw new LeaseHttpError("INVALID", 403);
  if (nowMs >= expiresMs) throw new LeaseHttpError("EXPIRED", 403);
  return payload;
}

export function parseStatusFile(raw) {
  const data = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (!data || typeof data !== "object" || !Number.isInteger(data.serial) || !data.devices || typeof data.devices !== "object") {
    throw new Error("INVALID_STATUS_FILE");
  }
  const devices = {};
  for (const [code, until] of Object.entries(data.devices)) {
    const ms = Date.parse(String(until));
    if (DEVICE_CODE_RE.test(code) && Number.isFinite(ms)) devices[code] = ms;
  }
  return { serial: data.serial, strict: data.strict === true, devices };
}

/** Issue a signed ed25519-lease-v1 token using GitHub status.json for monthly expiry enforcement. */
export async function issueLease({
  license,
  machinePublic,
  material,
  statusFile,
  keyScope = null,
  appVersion = null,
  clientVersion = null,
  nowMs = Date.now(),
  defaultDurationDays = 7,
  defaultGraceDays = 3,
}) {
  if (typeof machinePublic !== "string" || !PUBKEY_RE.test(machinePublic)) {
    throw new LeaseHttpError("INVALID_MACHINE_PUBKEY", 400);
  }
  for (const v of [appVersion, clientVersion]) {
    if (v != null && (typeof v !== "string" || !VERSION_RE.test(v))) {
      throw new LeaseHttpError("INVALID_VERSION", 400);
    }
  }
  if (!material || !material.signer_private || !material.certificate) {
    throw new LeaseHttpError("LEASE_UNAVAILABLE", 404);
  }

  const retired = Array.isArray(material.retired) ? material.retired : [];
  let contentKeyHex = "";
  if (keyScope === "product") {
    if (clientVersion && retired.includes(clientVersion)) throw new LeaseHttpError("LEASE_VERSION_RETIRED", 403);
    contentKeyHex = material.content_key || "";
  } else if (appVersion == null) {
    contentKeyHex = material.content_key || "";
  } else if (retired.includes(appVersion)) {
    throw new LeaseHttpError("LEASE_VERSION_RETIRED", 403);
  } else {
    contentKeyHex = (material.content_keys && material.content_keys[appVersion]) || "";
  }
  if (!contentKeyHex) throw new LeaseHttpError("LEASE_VERSION_UNSUPPORTED", 403);

  const code = await deviceCode(license.machine_id);
  const licenseEndMs = Date.parse(license.expires_at);
  let expiresMs;
  let graceSeconds;

  if (statusFile && Object.prototype.hasOwnProperty.call(statusFile.devices, code)) {
    const paidUntilMs = statusFile.devices[code];
    if (nowMs >= paidUntilMs) throw new LeaseHttpError("PAYMENT_DUE", 403);
    expiresMs = Math.min(licenseEndMs, paidUntilMs);
    graceSeconds = 0; // Paid-until timestamp already covers up to 23:59:59 VN on the lock day.
  } else if (statusFile && statusFile.strict) {
    throw new LeaseHttpError("PAYMENT_DUE", 403);
  } else {
    expiresMs = Math.min(licenseEndMs, nowMs + defaultDurationDays * 86400_000);
    graceSeconds = defaultGraceDays * 86400;
  }

  // Unix timestamp in seconds is strictly > sequential VPS counters (1, 2, 3, ...) and monotonic without a database.
  const counter = Math.max(1, Math.floor(nowMs / 1000));
  const nonceHex = bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
  const issuedIso = new Date(nowMs).toISOString().replace(/\.\d{3}Z$/, "Z");
  const expiresIso = new Date(expiresMs).toISOString().replace(/\.\d{3}Z$/, "Z");
  const wrappedKey = await wrapContentKey(contentKeyHex, machinePublic);

  const payload = {
    license_id: license.license_id,
    machine_id: license.machine_id,
    product_id: license.product_id,
    counter,
    nonce: nonceHex,
    issued_at: issuedIso,
    expires_at: expiresIso,
    key_version: material.key_version,
    wrapped_key: wrappedKey,
    grace_seconds: graceSeconds,
  };
  if (keyScope === "product") payload.key_scope = "product";

  const signature = await signEd25519(material.signer_private, "machine-lease-v1", payload);
  const envelope = {
    scheme: "ed25519-lease-v1",
    certificate: material.certificate,
    payload,
    signature,
  };
  const token = b64urlEncode(canonicalBytes(envelope));
  return { lease: token, counter, expires_at: expiresIso, grace_seconds: graceSeconds };
}
