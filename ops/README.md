# Operator tools

Start with the v1 update lane in [OPERATIONS](../docs/OPERATIONS.md) section 2;
access and the launch-era modes are in [CICD-FLY](../docs/CICD-FLY.md). GitHub CI has no production
credentials and never deploys. Keep operator evidence and credentials outside this repo.

| Tool | Purpose |
|---|---|
| `release.py` / `deploy-fly.sh` | Owner release: exact main/CI, temporary acceptance, backup, promotion and verification; `--v1-fresh` per [FIRST-ENTRY](../docs/FIRST-ENTRY.md) |
| `local_acceptance.py` | Disposable Docker + PG18 checks against the exact image with realistic-size synthetic media |
| `deploy_digest.py` | Immutable-image promotion, app/tick reconciliation and schema-aware recovery |
| `backup_fly.py` | Database/media capture with independent restore and append-only guard verification |
| `deployed_checks.py` | Auth, evidence and media checks; production replays existing signed media |
| `v1_acceptance.py` | `--v1-fresh` exact-image acceptance: Docker + PG18, synthetic curator and Genesis, dump/restore commitment equality |
| `v1_checks.py` | v1 `/health` identity, `/ready`, read-only zero and populated checks, private export capture |
| `v1_identity.py`, `v1_backup.py` | Expected v1 identity recomputed from the checkout; v1 store inspection, trigger proof and export match for backups |
| `seal_v1.py` | Operator-held, hash-chained log of node seals (`GET /v1/seal`): fetch and verify one seal, re-verify the whole log, print the hourly launchd plist ([OPERATIONS](../docs/OPERATIONS.md) section 8) |
| `capture_evidence.py`, `evidence_eval.py`, `validate.py` | Capture and evaluate evidence without confusing integrity with truth |
| `corpus_audit.py` | [Read-only corpus/source audit](../docs/evaluation/corpus-audit.md): aggregates, private capture, API crawl and evidence review queue |
| `tt-differential.py` | Compare pinned upstream classification vectors |
| `ccdb.py` | Explicit operator database connection |
| `local_generate.py` | [Local open-model pilot](../docs/LOCAL-GENERATION.md), at most three entries; no publication capability |
| `model_catalog.py`, `model_daily.py` | Daily catalog discovery and explicit human selection; no paid inference or automatic model changes |
| `model_runtime.py`, `model_evaluate.py` | [Reviewed hosted routes and bounded parallel evaluation](../docs/MODEL-OPERATIONS.md), private evidence and spend accounting |
| `proposal_view.py` | One validated, unpublished proposal as a read-only loopback graph |

Content publication needs its own human approvals and execution. A deploy authorization
is not a content approval. Do not edit approved artifact bytes, applied migrations,
ledger identity, or signed evidence during cleanup. Missing checks remain NOT RUN.

Legacy repair scripts are historical utilities. Do not use them against
production based on their presence here. Railway is retired; its deploy stub
and database proxy script were removed on 2026-12-13. Deployment uses Fly only.

## Operating the live v1 node

Update releases (`deploy-fly.sh --v1-update`), scheduled verified backups
(`schedule_backups.py`), monitoring (`monitor_v1.py`), proxy ownership
(`fly_proxy.py`, `owner_jobs.py`), restore drills, the Fly-native alternative
and the seal log (`seal_v1.py`) are in [OPERATIONS](../docs/OPERATIONS.md).
