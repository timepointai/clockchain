# Clockchain topology

One page that names every surface of the Clockchain v1 stack and where it is
defined. Checked against source and the live hosts on 2026-10-14; the code
sections were rechecked on 2026-11-23, and the list of running services was
updated on 2026-12-15. How the parts work together is in
[ARCHITECTURE.md](ARCHITECTURE.md).

State on 2026-12-15: the node, the database and the public gateway run. The
hosted explorer at `timepoint-clockchain-explorer.fly.dev` serves on demand: its
machine stops when idle and starts on the next request (checked 2026-12-15). The
explorer also builds and runs locally from `web/explorer`. The three consumer services (Timepoint
MCP server, API gateway, web app) were stopped on 2026-12-15 (start-on-request off) and nothing uses
them.

- HTTP routes, parameters and response shapes: [reference/openapi.json](reference/openapi.json)
  (OpenAPI 3.1). `ops/test_openapi_routes.py` fails CI if the spec and the
  routers disagree.
- Contract prose: [PUBLIC-ACCESS.md](PUBLIC-ACCESS.md) (public gateway) and
  [USING-THE-NODE.md](USING-THE-NODE.md) (node routes and data model).

```
 browsers / agents / apps
   │
   ├─ timepoint-clockchain-explorer.fly.dev ── static explorer + Wasm verifier ─┐
   ├─ Python / TypeScript public clients ───────────────────────────────────────┤
   ▼                                                                            ▼
 clockchain.timepointai.com/public/v1   (= timepoint-clockchain-gateway.fly.dev)
 cc-gateway: GET only, no key from callers, 60 req/min per address, cached reads
   │  Bearer read key, private network
   ▼
 cc-node v1 (private Fly app, no public ingress)
   │  writes: cc-publisher v1 (operator, Bearer API key)
   ▼
 Postgres (private Fly app)
```

## Services

| Service | Where | Source | Exposes |
|---|---|---|---|
| Node | private Fly app | `crates/cc-node` (`serve_v1.rs::router_with`) | 12 routes: health, ready, robots, 6 reads (snapshot, subjects, prose, support, receipts, seal), 3 writes (candidates, bodies, export). Auth: read key or API key; writes API key only. |
| Public gateway | `clockchain.timepointai.com`, `timepoint-clockchain-gateway.fly.dev` | `crates/cc-gateway` (`lib.rs::router`), template `deploy/public/` | The index (`/public/v1`, also `/`) and 6 reads under `/public/v1`: health, snapshot, subjects, prose, support, receipts. No seal or export. |
| Explorer | `timepoint-clockchain-explorer.fly.dev` (stops when idle, starts on request), or run locally | `web/explorer`, `crates/cc-wasm-verify`, template `deploy/explorer/` | Views `#/` subjects, `#/subject/{id}`, `#/dag`, `#/edges`, `#/kind/{id}`, `#/verify`. Recomputes event ids, corpus digest, filter_version and commitment in the browser; signatures only with a supplied export. |
| Database | private Fly app | `migrations/` (v0) and the v1 store in `cc-node` | Postgres, private. |

## Clients

| Client | Where | Calls | Notes |
|---|---|---|---|
| Python client `clockchain-public` 0.1.0 | `clients/python` | the 6 `/public/v1` routes | Vendored by timepoint-mcp, timepoint-api-gateway and timepoint-web-app. Does not verify. |
| TypeScript client `@clockchain/public-client` 0.1.0 | `clients/typescript` | the 6 `/public/v1` routes | Fixtures in `clients/fixtures/v1`, replayed through cc-gateway in CI. |

## Former consumers (other repos; stopped 2026-12-15)

The MCP server, API gateway and web app were stopped on 2026-12-15 (start-on-request off). The rows
below record what each called while it ran. The audit is in
[INTEGRATIONS.md](INTEGRATIONS.md).

| Consumer | Where | Called | Notes |
|---|---|---|---|
| MCP | timepoint-mcp `app/tools/clockchain_v1.py` | health, snapshot, subjects + prose, support | Tools `clockchain_v1_status`, `_list_subjects`, `_get_subject`, `_support`. Caller needs an MCP key with `read`; nothing is forwarded upstream. Flag `CLOCKCHAIN_V1_PUBLIC_ENABLED`. |
| API gateway | timepoint-api-gateway `gateway/routes/clockchain_v1.py` | the 6 routes, 1:1 under `/api/v1/clockchain/v1/*` | No auth or credits. Flag on in production. The legacy v0 `/api/v1/clockchain/*` router is still mounted behind it. |
| Web app | timepoint-web-app `app/clockchain_v1.py`, `app/routes/clockchain.py` | snapshot, subjects + prose | `GET /clockchain` and `/clockchain/{subject}`; legacy paths redirect. Its own MCP points callers to timepoint-mcp. |
| Landing | timepoint-landing `public/.well-known/ai-plugin.json`, `public/dev.html` | advertises `/public/v1` | The `/clockchain` gallery in `server.js` still reads the v0 node route `/v1/recents` with a gallery key; v1 serves no such route, so the gallery is empty. |

## Operator tools (not HTTP)

- `cc-publisher v1`: `keygen`, `pubkey`, `node-info`, `genesis`, `submit`, `grants`, `delegate`, `revoke`, `verify`, `context`, `correction`, `edge assert|reaffirm`, `attest`, `entry`, `review-packet`, `submit-packet`. See [PUBLISHER-V1.md](PUBLISHER-V1.md), [KEYS.md](KEYS.md).
- `cc-node` subcommands: `serve` (default), `provision-v1`; `migrate` is v0 only.
- `ops/`: release and update lane (`v1_update.py`, `deploy_digest.py`, `release.py`), backups (`v1_backup.py`, `schedule_backups.py`), monitor (`monitor_v1.py`, every 15 min on `/health` and `/ready`), seal log (`seal_v1.py`, hourly `GET /v1/seal`). See [OPERATIONS.md](OPERATIONS.md) and [ops/README.md](../ops/README.md).
- Libraries: `cc-core` (canon, hashing, identity), `cc-filter` (feasibility rule), `cc-ledger`, `cc-authoring`, `cc-anchor` (v0 anchoring), `cc-migrator` (v0), `cc-testkit`, `cc-wasm-vectors`.

## CI (`.github/workflows/ci.yml`)

`check` (fmt, clippy, Wasm builds and vectors, explorer, tests on real Postgres, client fixtures through cc-gateway, Python client, ops tests including the OpenAPI check), `clients-ts`, `stage0`.

## Docs index

See [README.md](README.md), the docs index.
