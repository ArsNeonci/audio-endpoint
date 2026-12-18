# audio-endpoint

Signed address file (`endpoint.json` + `endpoint.json.sig`), monthly renewal manager (`manage/`), and Cloudflare Worker (`worker/`) that issues `ed25519-lease-v1` leases backed by GitHub `status.json`.

> Do not edit `endpoint.json` or `endpoint.json.sig` by hand (written only by `packaging/publish_endpoint.py`, otherwise the signature breaks).

## Cloudflare Worker lease issuer (`POST /v1/lease`)

The Worker serves static files from `ASSETS`, proxies live `status.json` from GitHub, and handles `POST /v1/lease` so apps (including existing releases stuck on `G108`) can obtain valid leases directly from GitHub renewals when the VPS is off.

### 1. Export & upload the `LEASE_CONFIG` secret (once, from your PC)
Never commit `LEASE_CONFIG` to any repository. Pipe it straight into Cloudflare Worker Secrets:

```powershell
# From admin CSV export + admin-master.key:
python "admin-system-server\admin-system\export_worker_lease_config.py" `
  --csv path\to\audio-admin-export.csv `
  --master-key-file path\to\admin-master.key | npx --prefix audio-endpoint wrangler secret put LEASE_CONFIG
```

### 2. Deploy the Worker
```powershell
cd audio-endpoint
npx wrangler deploy
```

Verify health (never exposes secrets):
`GET https://audio-endpoint.9hstv2fmhh.workers.dev/v1/health` → `{"ok":true,"mode":"github-lease-worker","configured":true}`

### 3. Point `endpoint.json` gateway to the Worker (when VPS is off)
```powershell
python "audio-translates\packaging\publish_endpoint.py" `
  --gateway https://audio-endpoint.9hstv2fmhh.workers.dev `
  --billing https://billing.arsneonci.space `
  --out audio-endpoint --push
```
*(When turning the VPS back on later, run `publish_endpoint.py` again with `--gateway https://audio-gateway.arsneonci.space`.)*

### Tests
```powershell
node --test audio-endpoint/worker/lease.test.mjs
node audio-endpoint/manage/logic.test.js
```
