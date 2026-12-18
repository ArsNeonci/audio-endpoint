import assert from "node:assert/strict";
import test from "node:test";
import worker from "./index.js";
import {
  b64urlDecode,
  b64urlEncode,
  bytesToHex,
  canonicalBytes,
  canonicalString,
  deviceCode,
  issueLease,
  LeaseHttpError,
  parseStatusFile,
  verifyLicense,
} from "./lease.js";

const ENC = new TextEncoder();
const DEC = new TextDecoder();
const INFO = ENC.encode("audio-content-key-v1");
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function concat(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function genEd25519() {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const seed = pkcs8.slice(pkcs8.length - 32);
  return { pair, pubB64: b64urlEncode(pubRaw), seedHex: bytesToHex(seed) };
}

async function sign(privateKey, domain, value) {
  const msg = concat(ENC.encode(domain + "\0"), canonicalBytes(value));
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, msg);
  return b64urlEncode(new Uint8Array(sig));
}

async function verify(pubB64, domain, value, sigB64) {
  const key = await crypto.subtle.importKey("raw", b64urlDecode(pubB64), { name: "Ed25519" }, false, ["verify"]);
  const msg = concat(ENC.encode(domain + "\0"), canonicalBytes(value));
  return crypto.subtle.verify({ name: "Ed25519" }, key, b64urlDecode(sigB64), msg);
}

async function unwrapKey(machinePrivateKey, wrapped) {
  const ephPub = await crypto.subtle.importKey("raw", b64urlDecode(wrapped.eph), { name: "X25519" }, false, []);
  const shared = await crypto.subtle.deriveBits({ name: "X25519", public: ephPub }, machinePrivateKey, 256);
  const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  const aesKey = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: INFO },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64urlDecode(wrapped.nonce), additionalData: INFO },
    aesKey,
    b64urlDecode(wrapped.ct),
  );
  return bytesToHex(new Uint8Array(plain));
}

async function makeFixture({ expiresAt = "2126-10-14T00:00:00Z" } = {}) {
  const root = await genEd25519();
  const licSigner = await genEd25519();
  const leaseSigner = await genEd25519();
  const machineX25519 = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const machinePubB64 = b64urlEncode(new Uint8Array(await crypto.subtle.exportKey("raw", machineX25519.publicKey)));
  const productId = "audio-translate-plus";
  const machineId = "a".repeat(64);
  const contentKeyHex = "11".repeat(32);

  const licCertPayload = { product_id: productId, key_version: 1, public_key: licSigner.pubB64 };
  const licCert = { payload: licCertPayload, signature: await sign(root.pair.privateKey, "product-signing-key-v1", licCertPayload) };
  const licPayload = {
    license_id: "lic_test_01",
    entitlement_id: "ent_test_01",
    customer_id: "cust_test_01",
    product_id: productId,
    machine_id: machineId,
    sequence: 1,
    activated_at: "2026-10-14T00:00:00Z",
    issued_at: "2026-10-14T00:00:00Z",
    expires_at: expiresAt,
    key_version: 1,
  };
  const licToken = b64urlEncode(canonicalBytes({
    scheme: "ed25519-v1",
    certificate: licCert,
    payload: licPayload,
    signature: await sign(licSigner.pair.privateKey, "machine-license-v1", licPayload),
  }));

  const leaseCertPayload = { product_id: productId, key_version: 2, public_key: leaseSigner.pubB64 };
  const leaseCert = { payload: leaseCertPayload, signature: await sign(root.pair.privateKey, "product-lease-key-v1", leaseCertPayload) };
  const material = {
    key_version: 2,
    signer_private: leaseSigner.seedHex,
    certificate: leaseCert,
    content_key: contentKeyHex,
    content_keys: {},
    retired: ["3.0.0"],
  };
  const roots = { [productId]: root.pubB64 };
  const code = await deviceCode(machineId);
  return { root, licToken, licPayload, material, roots, machineX25519, machinePubB64, contentKeyHex, code };
}

test("canonicalString sorts keys and escapes non-ASCII", () => {
  assert.equal(canonicalString({ b: 1, a: "Việt" }), '{"a":"Vi\\u1ec7t","b":1}');
});

test("verifyLicense accepts valid token and rejects expired/tampered", async () => {
  const f = await makeFixture();
  const payload = await verifyLicense(f.licToken, f.roots, Date.parse("2026-12-18T13:00:00Z"));
  assert.equal(payload.license_id, "lic_test_01");

  const expired = await makeFixture({ expiresAt: "2026-12-01T00:00:00Z" });
  await assert.rejects(
    verifyLicense(expired.licToken, expired.roots, Date.parse("2026-12-18T13:00:00Z")),
    (err) => err instanceof LeaseHttpError && err.code === "EXPIRED",
  );
});

test("issueLease signs valid ed25519-lease-v1 matching status.json paid_until and unwraps content_key", async () => {
  const f = await makeFixture();
  const nowMs = Date.parse("2026-12-18T13:00:00Z");
  const paidUntil = "2027-01-25T16:59:59Z";
  const statusFile = parseStatusFile({ serial: 5, strict: false, devices: { [f.code]: paidUntil } });

  const issued = await issueLease({
    license: f.licPayload,
    machinePublic: f.machinePubB64,
    material: f.material,
    statusFile,
    keyScope: "product",
    clientVersion: "4.2.0",
    nowMs,
  });

  assert.equal(issued.expires_at, paidUntil);
  assert.equal(issued.grace_seconds, 0);
  assert.equal(issued.counter, Math.floor(nowMs / 1000));

  const env = JSON.parse(DEC.decode(b64urlDecode(issued.lease)));
  assert.equal(env.scheme, "ed25519-lease-v1");
  assert.equal(await verify(f.root.pubB64, "product-lease-key-v1", env.certificate.payload, env.certificate.signature), true);
  assert.equal(await verify(env.certificate.payload.public_key, "machine-lease-v1", env.payload, env.signature), true);
  assert.equal(env.payload.key_scope, "product");
  assert.equal(await unwrapKey(f.machineX25519.privateKey, env.payload.wrapped_key), f.contentKeyHex);
});

test("issueLease blocks overdue or strict-unlisted devices and allows unmanaged devices", async () => {
  const f = await makeFixture();
  const nowMs = Date.parse("2026-12-18T13:00:00Z");

  // Overdue
  const overdueStatus = parseStatusFile({ serial: 6, strict: false, devices: { [f.code]: "2026-12-16T16:59:59Z" } });
  await assert.rejects(
    issueLease({ license: f.licPayload, machinePublic: f.machinePubB64, material: f.material, statusFile: overdueStatus, keyScope: "product", nowMs }),
    (err) => err instanceof LeaseHttpError && err.code === "PAYMENT_DUE" && err.status === 403,
  );

  // Strict + unlisted
  const strictStatus = parseStatusFile({ serial: 6, strict: true, devices: {} });
  await assert.rejects(
    issueLease({ license: f.licPayload, machinePublic: f.machinePubB64, material: f.material, statusFile: strictStatus, keyScope: "product", nowMs }),
    (err) => err instanceof LeaseHttpError && err.code === "PAYMENT_DUE" && err.status === 403,
  );

  // Non-strict + unlisted -> default 7-day lease + 3-day grace
  const openStatus = parseStatusFile({ serial: 6, strict: false, devices: {} });
  const issued = await issueLease({ license: f.licPayload, machinePublic: f.machinePubB64, material: f.material, statusFile: openStatus, keyScope: "product", nowMs });
  assert.equal(issued.expires_at, "2026-12-25T13:00:00Z");
  assert.equal(issued.grace_seconds, 3 * 86400);

  // Retired version
  await assert.rejects(
    issueLease({ license: f.licPayload, machinePublic: f.machinePubB64, material: f.material, statusFile: openStatus, keyScope: "product", clientVersion: "3.0.0", nowMs }),
    (err) => err instanceof LeaseHttpError && err.code === "LEASE_VERSION_RETIRED",
  );
});

test("worker fetch handles POST /v1/lease and GET /v1/health end-to-end", async () => {
  const f = await makeFixture();
  const statusJson = JSON.stringify({ serial: 9, strict: true, devices: { [f.code]: "2027-01-25T16:59:59Z" } });
  const env = {
    LEASE_CONFIG: JSON.stringify({ roots: f.roots, materials: { "audio-translate-plus": f.material } }),
    ASSETS: {
      async fetch(req) {
        if (new URL(req.url).pathname === "/status.json") return new Response(statusJson, { status: 200 });
        return new Response("static-ok", { status: 200 });
      },
    },
  };

  // Stub global fetch so status.json comes from our test fixture
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(statusJson, { status: 200 });
  try {
    const health = await worker.fetch(new Request("https://audio-endpoint.workers.dev/v1/health"), env);
    assert.equal(health.status, 200);
    assert.deepEqual(await health.json(), { ok: true, mode: "github-lease-worker", configured: true });

    const req = new Request("https://audio-endpoint.workers.dev/v1/lease", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `License ${f.licToken}` },
      body: JSON.stringify({ machine_public: f.machinePubB64, key_scope: "product", client_version: "4.2.0" }),
    });
    const res = await worker.fetch(req, env);
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.expires_at, "2027-01-25T16:59:59Z");
    assert.equal(typeof data.lease, "string");
  } finally {
    globalThis.fetch = origFetch;
  }
});
