// Cloudflare Worker for audio-endpoint:
// - Serves static files (endpoint.json, endpoint.json.sig, manage/) from ASSETS
// - Proxies live status.json from GitHub (so updates from manage/ take effect immediately)
// - Handles POST /v1/lease: verifies the app's signed license, checks GitHub status.json, and signs a valid ed25519-lease-v1 lease.

import { LeaseHttpError, issueLease, parseStatusFile, verifyLicense } from "./lease.js";

const DEFAULT_STATUS_URLS = [
  "https://raw.githubusercontent.com/ArsNeonci/audio-endpoint/main/status.json",
  "https://arsneonci.github.io/audio-endpoint/status.json",
];

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

async function fetchLiveStatusRaw(env, request) {
  const urls = env.STATUS_URL ? [env.STATUS_URL, ...DEFAULT_STATUS_URLS] : DEFAULT_STATUS_URLS;
  let best = null;
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        headers: { "User-Agent": "audio-endpoint-worker/1", "Cache-Control": "no-cache" },
        cf: { cacheTtl: 0, cacheEverything: false },
      });
      if (!res.ok) continue;
      const text = await res.text();
      const parsed = parseStatusFile(text);
      if (!best || parsed.serial > best.parsed.serial) best = { text, parsed };
    } catch {
      // Try next mirror
    }
  }
  if (!best && env.ASSETS) {
    try {
      const assetRes = await env.ASSETS.fetch(new Request(new URL("/status.json", request.url)));
      if (assetRes.ok) {
        const text = await assetRes.text();
        best = { text, parsed: parseStatusFile(text) };
      }
    } catch {
      // No static status.json either
    }
  }
  return best;
}

function loadLeaseConfig(env) {
  if (!env || !env.LEASE_CONFIG) return null;
  if (typeof env.LEASE_CONFIG === "object") return env.LEASE_CONFIG;
  try {
    return JSON.parse(String(env.LEASE_CONFIG).replace(/^\uFEFF/, "").trim());
  } catch {
    return null;
  }
}

async function handleLease(request, env) {
  const config = loadLeaseConfig(env);
  if (!config || !config.roots || !config.materials) {
    return jsonResponse({ error: "LEASE_UNAVAILABLE" }, 404);
  }
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("License ")) {
    return jsonResponse({ error: "LICENSE_REQUIRED" }, 401);
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "INVALID_JSON" }, 400);
  }
  if (!body || typeof body !== "object") {
    return jsonResponse({ error: "INVALID_JSON" }, 400);
  }

  try {
    const token = auth.slice("License ".length).trim();
    const license = await verifyLicense(token, config.roots);
    const live = await fetchLiveStatusRaw(env, request);
    const material = config.materials[license.product_id];
    const issued = await issueLease({
      license,
      machinePublic: body.machine_public,
      material,
      statusFile: live ? live.parsed : null,
      keyScope: body.key_scope ?? null,
      appVersion: body.app_version ?? null,
      clientVersion: body.client_version ?? null,
      defaultDurationDays: Number(env.DEFAULT_DURATION_DAYS) || 7,
      defaultGraceDays: Number(env.DEFAULT_GRACE_DAYS) || 3,
    });
    return jsonResponse(issued, 200);
  } catch (err) {
    if (err instanceof LeaseHttpError) {
      return jsonResponse({ error: err.code }, err.status);
    }
    return jsonResponse({ error: "LEASE_ERROR" }, 500);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/v1/lease") {
      return handleLease(request, env);
    }
    if (request.method === "GET" && url.pathname === "/v1/health") {
      return jsonResponse({ ok: true, mode: "github-lease-worker", configured: Boolean(env && env.LEASE_CONFIG) }, 200);
    }
    if (request.method === "GET" && url.pathname === "/status.json") {
      const live = await fetchLiveStatusRaw(env, request);
      if (live) {
        return new Response(live.text, {
          status: 200,
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
    }
    if (env && env.ASSETS) {
      return env.ASSETS.fetch(request);
    }
    return jsonResponse({ error: "NOT_FOUND" }, 404);
  },
};
