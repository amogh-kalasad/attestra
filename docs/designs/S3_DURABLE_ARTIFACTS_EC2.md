# Attestra EC2 Compose + S3 Durable Artifact Storage (Phases 1–3)

| Field | Value |
|-------|-------|
| **Author** | TBD |
| **Date** | 2026-12-04 |
| **Status** | Approved — ready for implementation |
| **Product** | Attestra (security engagement platform) |
| **Runtime** | AWS EC2 + Docker Compose → MongoDB Atlas + S3 |
| **Related** | DATA-002 (`docs/PRODUCTION_REMEDIATION_PLAN.md`), `docs/EC2_DOCKER_PRODUCTION.md`, `lat.md/architecture.md` § EC2 Docker Compose production |

---

## Overview

Attestra already has a pluggable object store (`ATTESTRA_STORAGE=mongo|s3|local`) and an EC2 instance role with List/Get/Put/Delete on `attestra-prod-s3`. Evidence and imports go through `services._store` → `get_storage()`, but readers only follow `mongo://` sidecars—not `s3://`. Reports (HTML/PDF/DOCX) and scanner raw trees still live only under the EBS bind mount `/opt/attestra/data`. A Docker rebuild therefore risks losing durable engagement artifacts that operators expect to survive recreate.

This design makes S3 the durable home for three artifact classes—**evidence/screenshots**, **sealed reports + exports**, and **scanner raw outputs**—while Atlas remains the system of record for metadata and GridFS remains readable for legacy evidence. Phases 1–3 are one coherent production plan, shipped as independently mergeable PRs. EBS `/opt/attestra/data` becomes scratch/working storage (scanner bind mounts, signing rewrites, auth-secrets, Fernet ciphertext, scanner-cache). Fernet credentials and auth-secrets stay local and never enter S3 as part of this work.

---

## Background & Motivation

### Current state (verified)

| Concern | Behavior today | Gap |
|---------|----------------|-----|
| Evidence / imports | `_store` → `get_storage().put()`; non-local backends write a sidecar file under `DATA_DIR` whose text is the URI (`mongo://…` or `s3://…`) | `read_stored_bytes` / `read_evidence_bytes` follow **`mongo://` only** (`attestra/services.py`); duplicates in `cert_expiry.py`; `proof/store.py#load_pair` reads raw path bytes (hashes URI text under GridFS/S3) |
| Path / tenant checks | `assert_evidence_path_readable` requires a real file under tenant roots | Sidecar files exist, but URI scheme checks inside readers omit `s3://` tenant-key validation |
| Reports | `generate_report` / `to_pdf` / `to_docx` write only local paths; Mongo `reports` stores `path` / `pdf_path` / `docx_path` as filesystem strings | DATA-002: no `get_storage()` put; downloads use `FileResponse` / `path.read_bytes()` |
| Signing / QA | `_reseal_for_signing`, `verify_report`, QA runner hash/read `Path(r.path)` | Must keep byte-exact sealed contract when serving from S3 |
| Scanner raw | Adapters write `DATA_DIR/raw/scan-*`; `jobs/durable.py` sets `scan_runs.raw_artifact_uri = str(result.raw_path)` | Local-only; lost if host data wiped. All `_read_bytes` variants require `Path(...).is_file()` before sidecar follow |
| Compose | `${ATTESTRA_STORAGE:-mongo}` + `ATTESTRA_S3_*` on migrate/api/workers; bind `${ATTESTRA_DOCKER_HOST_DATA_DIR}:/data` | Docs already warn: keep `STORAGE=mongo` until s3 readers work |
| IAM | EC2 instance role on `arn:aws:s3:::attestra-prod-s3` | Correct; no static keys in `.env`. (`docs/ENVIRONMENT_CONFIGURATION.md` still says “IRSA” — EC2 Compose uses instance role; EKS uses IRSA) |
| Image deps | `boto3` is a **main** dependency in `pyproject.toml` (also listed under optional `s3`) | Image already has boto3 via lock/install; no Compose change required for the library |
| Retention | `ops/retention.py#_unlink` deletes local files only | GridFS (and future S3) objects are orphaned on purge today |

### Pain points

1. **Cannot flip `ATTESTRA_STORAGE=s3` in production** without breaking evidence download, report embeds, QA evidence hash checks, and TLS/history raw readers that call `read_stored_bytes` / `_read_bytes`.
2. **DATA-002**: sealed reports are not durable across host disk loss or mistaken volume cleanup.
3. **Operator expectation**: `docker compose up --build --force-recreate` must retain Atlas + S3 + any unmigrated bind-mounted data; EBS should not be the only copy of engagement evidence.

---

## Goals & Non-Goals

### Goals

1. **Phase 1** — Evidence/screenshots (and imports via `_store`) end-to-end on S3: put already works; fix all readers and tenant checks (including duplicate URI logic); enable `ATTESTRA_STORAGE=s3` safely.
2. **Phase 2** — Reports HTML/PDF/DOCX dual-written to storage with Mongo `*_uri` fields; download/verify/QA/sign resolve from storage when local missing; signing/QA/verify remain hash-correct (DATA-002).
3. **Phase 3** — After successful `import_results` / `status=done`, upload **primary report + known logs** (KD-11) to S3; verify `get`+`raw_sha256` before replacing primary local bytes with an `s3://` sidecar; keep `raw_artifact_uri` as the **local path** (KD-9); optional `raw_storage_uri`; optional companion prune under the same verify gate; Object Lock off (KD-10).
4. Production EC2 matrix, retention/rollback, IAM (instance role only), staged verification checklist.
5. Incremental PR plan; each PR independently reviewable and mergeable.

### Non-Goals

- Putting Fernet ciphertext, auth-secrets, signing keys, or scanner-cache into S3.
- Replacing Atlas as the metadata store or migrating off Mongo persistence.
- Mandatory one-time bulk copy of all GridFS objects into S3 before cutover (optional ops tool only).
- Changing the EKS/Helm multi-tenant path beyond noting IRSA/terraform parity (`deploy/terraform`) and clarifying EC2 vs EKS credential docs.
- Enabling S3 Object Lock in the near term (`ATTESTRA_S3_OBJECT_LOCK` stays `0` per KD-10; revisit only if compliance later requires it).
- Presigned public URLs for client browsers (downloads stay proxy-through-API with authz).

---

## Key Decisions

| # | Decision | Rationale |
|---|----------|-----------|
| KD-1 | **Dual-read forever** for evidence: readers accept `mongo://` and `s3://` sidecars (and raw local bytes) | Safest cutover and rollback; no blocking GridFS→S3 migration; Atlas GridFS stays valid indefinitely |
| KD-2 | **Active backend = write path only**; reads are scheme-dispatched, not backend-gated | Flipping `ATTESTRA_STORAGE` must not orphan prior URIs |
| KD-3 | Reports use **dual-write local + S3**, serve S3 when local missing | Signing reseals mutate local HTML (`_reseal_for_signing`); local scratch preserves that workflow; S3 is durability |
| KD-4 | **Closed:** Always dual-write report bytes to S3 when `ATTESTRA_REPORTS_TO_STORAGE=1`. Mongo `path` / `pdf_path` / `docx_path` remain absolute **local working paths** (full bytes, never URI-text overwrite in v1). After successful put, set `html_uri` / `pdf_uri` / `docx_uri`. `resolve_report_bytes` tries: (1) local non-sidecar file, (2) matching `*_uri`, (3) local sidecar if present | Implementable without hedging; `report_store.set_fields` already accepts additive keys; avoids PR-4 breaking downloads before PR-5 |
| KD-5 | Scanner adapters **always write local `raw/` first**; upload is a post-success step in `jobs/durable.py` | Nested `docker run -v` requires real host dirs under `ATTESTRA_DOCKER_HOST_DATA_DIR` |
| KD-6 | **IAM instance role only** on EC2 Compose; leave `AWS_ACCESS_KEY_ID` unset. EKS/Helm continues to use IRSA | Matches `docs/EC2_DOCKER_PRODUCTION.md`; containers inherit IMDS credentials |
| KD-7 | **ArtifactRepository** registration for S3 puts: `gridfs_id=None`, `backend="s3"`, `etag`, `bucket`, `key`; soft-fail at call site | Uniform inventory for retention/audit; motivates fixing today’s GridFS orphan-on-purge gap |
| KD-8 | Never `docker compose down -v` in prod runbooks; Atlas + S3 external; bind mount persists | Operator durability contract |
| KD-9 | **`raw_artifact_uri` stays a filesystem path** under `DATA_DIR/raw/…`. After S3 upload, that path’s contents become an `s3://` sidecar (same pattern as evidence `_store`). Optional additive `raw_storage_uri` holds the URI for inventory. Do **not** store a bare `s3://…` string in `raw_artifact_uri` | Every production `_read_bytes` (`services`, `history`, `cert_expiry`) does `Path(path_str).is_file()` before sidecar follow; a bare URI in Mongo returns `None` and breaks TLS/history/cert flows |
| KD-10 | **Object Lock stays off** for the next 90+ days: `ATTESTRA_S3_OBJECT_LOCK=0` on `attestra-prod-s3`. Reseal may overwrite same keys (or use new keys if lock is later enabled) | Operator decision 2026-12-04: not required by compliance in the near term; avoids COMPLIANCE retention blocking report reseal |
| KD-11 | **Raw S3 upload scope:** primary scanner report file **plus known tool logs / checks sidecars**; never a full directory walk of arbitrary files; **exclude** deny-listed auth filenames from `auth_web/scan_auth.py` | Operator decision 2026-12-04: enough for replay/history without uploading secrets or junk under `raw/scan-*` |

---

## Proposed Design

### Architecture (target)

```mermaid
flowchart TB
  subgraph clients [API / Workers]
    Store["_store / report writers / durable upload"]
    Read["resolve_stored_bytes / resolve_report_bytes"]
  end

  subgraph meta [MongoDB Atlas]
    Coll["collections: evidence, reports, scan_runs, artifacts"]
    GridFS["GridFS legacy mongo://"]
  end

  subgraph scratch [EBS /opt/attestra/data → /data]
    Sidecar["URI sidecars mongo:// and s3://"]
    ReportsLocal["tenants/*/reports working copies full bytes"]
    RawLocal["raw/scan-* working dirs + sidecars"]
    Secrets["auth-secrets, keys, Fernet store, scanner-cache"]
  end

  subgraph durable [S3 attestra-prod-s3]
    EvS3["tenants/{tid}/evidence|imports/..."]
    RepS3["tenants/{tid}/reports/..."]
    RawS3["tenants/{tid}/raw/scan-{id}/..."]
  end

  Store -->|put when STORAGE=s3| durable
  Store -->|sidecar + working files| scratch
  Store --> Coll
  Read -->|mongo://| GridFS
  Read -->|s3://| durable
  Read -->|local file / sidecar| scratch
  Secrets -.->|never uploaded by this design| durable
```

### Shared helpers (all phases)

Introduce a small resolution layer used by evidence, reports, and raw readers (names illustrative):

```python
# attestra/storage/resolve.py (new) — conceptual

_URI_SIDECAR_MAX = 1024

def is_uri_sidecar(data: bytes) -> bool:
    """True for tiny single-line mongo:// or s3:// sidecar files written by _store.

    local:// is accepted by get_bytes_for_uri for explicit URI strings / future use,
    but _store does NOT write local:// sidecars: LocalStorage returns a real file via
    path_for(), and ORM path fields point at that file's bytes directly.
    """
    if len(data) >= _URI_SIDECAR_MAX or b"\n" in data.strip():
        return False
    text = data.decode("utf-8", errors="replace").strip()
    return text.startswith(("mongo://", "s3://"))

def get_bytes_for_uri(uri: str) -> bytes:
    """Scheme-dispatch; does not depend on ATTESTRA_STORAGE."""
    if uri.startswith("mongo://"):
        from attestra.storage.mongo import MongoStorage
        return MongoStorage().get(uri)
    if uri.startswith("s3://"):
        from attestra.storage.s3 import S3Storage
        return S3Storage().get(uri)  # must pin bucket == config.S3_BUCKET
    if uri.startswith("local://"):
        from attestra.storage.local import LocalStorage
        return LocalStorage().get(uri)
    raise ValueError(f"unsupported storage URI: {uri}")

def read_path_or_sidecar(path: Path) -> bytes:
    data = path.read_bytes()
    if is_uri_sidecar(data):
        return get_bytes_for_uri(data.decode("utf-8").strip())
    return data
```

**Sidecar contract:** Sidecar files under `DATA_DIR` are for **`mongo://` and `s3://` only**. When `ATTESTRA_STORAGE=local`, `_store` returns a real filesystem path via `LocalStorage.path_for` and does not write URI-text sidecars. `get_bytes_for_uri("local://…")` exists for explicit URI handling / symmetry, not as the normal evidence path shape.

`ATTESTRA_STORAGE` continues to select **which backend `put` uses** via `get_storage()`. Readers must not call `get_storage().get(uri)` blindly when the active backend cannot parse another scheme (today `MongoStorage.get` only understands `mongo://`; `S3Storage.get` only understands `s3://` / bare keys). Scheme dispatch is mandatory.

### Key layout (S3 object keys)

Reuse the existing `_store` key shape so tenant isolation stays consistent:

```
tenants/{tenant_id}/evidence/{sha16}_{filename}
tenants/{tenant_id}/imports/{sha16}_{filename}
tenants/{tenant_id}/reports/eng{eid}-{kind}[-{fw}]-v{ver}.html|.pdf|.docx
tenants/{tenant_id}/raw/scan-{run_id}/{relative path under local raw dir}
```

Legacy non-tenant keys (`evidence/...`) remain readable if present. Bucket stays private; Block Public Access on; versioning on (already recommended in `docs/EC2_DOCKER_PRODUCTION.md`).

---

### Phase 1 — Evidence / screenshots on S3 end-to-end

#### Problem

`_store` already puts to S3 and writes a sidecar. Downloads and report embedding break because:

```169:198:attestra/services.py
def read_stored_bytes(path: Path) -> bytes:
    """Bytes behind a stored path; follows ``mongo://`` sidecar records..."""
    data = Path(path).read_bytes()
    if data.startswith(b"mongo://") and len(data) < 1024 and b"\n" not in data.strip():
        from attestra.storage.mongo import MongoStorage
        return MongoStorage().get(data.decode("utf-8").strip())
    return data
```

Duplicate / incomplete call sites (must be in PR-1, not left as “risk” only):

| Call site | Today | Required |
|-----------|-------|----------|
| `services.read_stored_bytes` / `read_evidence_bytes` | `mongo://` only | Shared helper; `s3://` + tenant prefix |
| `services._read_bytes` | `is_file()` then `read_stored_bytes` | OK once `read_stored_bytes` fixed (path must remain a real sidecar file — KD-9) |
| `history._read_bytes` | delegates to `read_stored_bytes` | OK once services fixed |
| `cert_expiry._read_bytes` | **reimplements** `mongo://` follow locally | Delete duplicate; call `services.read_stored_bytes` (or `read_path_or_sidecar`) |
| `proof/store.py#load_pair` | `Path(ev.path).read_bytes()` then hash | Use `read_evidence_bytes` / `read_stored_bytes` (already wrong under GridFS: hashes URI text) |
| `reports/qa/checks.py` ~438–450, ~702 | `startswith("mongo://")` skips / special-cases | Treat `s3://` the same; hash **blob** bytes via helper, not URI text |

#### Changes

1. **`read_stored_bytes` / `read_evidence_bytes`** — follow `s3://` (and keep `mongo://`) via scheme dispatch. For `s3://bucket/key`, enforce tenant prefix on `key` (`tenants/{tid}/…`) inside `read_evidence_bytes`.
2. **Delete / redirect duplicates** — `cert_expiry._read_bytes` must not keep a private `mongo://` branch; `proof/store.load_pair` must not raw-read path bytes.
3. **`assert_evidence_path_readable`** — keep requiring the sidecar/local path under tenant roots (unchanged). Do **not** put bare `s3://` strings in ORM `path` fields.
4. **QA checks** — replace `mongo://`-only branches with helper-based blob reads so integrity checks run against real evidence bytes for both GridFS and S3.
5. **Optional artifacts metadata** — see PR-2 concrete API (Phase 1 can ship readers without registration; registration is PR-2).
6. **Tests** — unit tests with moto or a fake client; s3 sidecar round-trip; cert_expiry + proof load_pair under sidecar; compose env test already asserts default `mongo`.

#### Grep-complete PR-1 caller checklist

Before merge, `rg` must show no remaining app-level URI follow logic outside `storage/resolve.py` (and thin wrappers):

```text
startswith.*mongo://
Path(ev.path).read_bytes
cert_expiry._read_bytes
proof/store.py
read_stored_bytes
read_evidence_bytes
```

#### Migration note (GridFS)

**Decision (KD-1): dual-read forever.** No mandatory copy. Existing `mongo://` sidecars keep working while new writes go to S3 when `ATTESTRA_STORAGE=s3`. Optional later: `attestra storage migrate-gridfs-to-s3` (dry-run + audited) — out of Phase 1 critical path.

#### Cutover (Phase 1)

**Do not set `ATTESTRA_STORAGE=s3` in the same commit/release as PR-1.** Ship PR-1 with `STORAGE=mongo`, verify GridFS + new helper paths, then cut over in PR-3 / ops change.

```bash
# On EC2 after image with reader fix is deployed AND verified under STORAGE=mongo:
# .env
ATTESTRA_STORAGE=s3
ATTESTRA_S3_BUCKET=attestra-prod-s3
# ATTESTRA_S3_ENDPOINT=   # empty for AWS
# ATTESTRA_S3_OBJECT_LOCK=0

docker compose -f compose.yaml -f compose.prod.yaml up -d --build --force-recreate api worker worker-2 migrate
# Verify: upload evidence → sidecar contains s3:// → download API returns bytes
# Verify: old mongo:// evidence still downloads
# Verify: proof replay / cert expiry still work
```

Rollback: set `ATTESTRA_STORAGE=mongo`, recreate api/workers. Dual-read keeps both URI families working.

---

### Phase 2 — Reports to S3 (DATA-002)

#### Problem

```1567:1581:attestra/reports/render.py
    report_dir = config.DATA_DIR / "tenants" / str(eng.tenant_id) / "reports"
    ...
    path.write_bytes(html)
    ...
    return report_store.create(..., path=str(path), sha256=sha, ...)
```

Note: generate today uses `write_bytes` + `chmod(0o444)`, **not** `_atomic_write_readonly` (that helper is used by export/reseal). Phase 2 should prefer adopting `_atomic_write_readonly` for generate as well.

Exports write sibling `.pdf` / `.docx` under the same directory (`export.py`). Download path `_report_file` requires `path.is_file()`; sealed download uses `FileResponse`; `verify_report` and `_reseal_for_signing` read/write the filesystem path.

#### Design (KD-4 closed)

**Dual-write only until resolve ships; local path always holds full bytes in v1:**

```mermaid
sequenceDiagram
  participant Gen as generate_report / export
  participant Local as DATA_DIR reports/
  participant S3 as S3Storage
  participant Mongo as report_store
  participant DL as download / verify / QA

  Gen->>Local: write sealed bytes (prefer _atomic_write_readonly)
  Gen->>S3: put(key, bytes) → s3://…
  Gen->>Mongo: path=local working path; html_uri/pdf_uri/docx_uri=s3://
  Note over Gen,Mongo: sha256 from sealed bytes; never replace local with URI text in v1

  DL->>Local: try local non-sidecar file
  alt local missing
    DL->>S3: get(html_uri / pdf_uri / docx_uri)
  end
  DL->>DL: hash / FileResponse / HTMLResponse from bytes
```

#### Sequencing rule (hard)

| PR | Allowed | Forbidden |
|----|---------|-----------|
| PR-4 (writers) | Local full bytes + S3 put + set `*_uri`; flag default **`ATTESTRA_REPORTS_TO_STORAGE=0`** until PR-5 | Replacing local report files with URI-text sidecars; defaulting the flag on when `STORAGE=s3` |
| PR-5 (resolve) | `resolve_report_bytes`; download/verify/QA/sign use it; then flag may default on with `STORAGE=s3` | Shipping resolve without writers is fine; shipping writers that delete local bytes without resolve is not |

PR-4 and PR-5 may ship as one release train / combined PR if preferred; if split, PR-4 alone must leave downloads working via local paths.

#### Concrete interface changes

1. **`resolve_report_bytes(report, *, kind="html"|"pdf"|"docx") -> bytes`**
   - Order: local non-sidecar file at `path`/`pdf_path`/`docx_path` → matching `html_uri`/`pdf_uri`/`docx_uri` → local sidecar only if somehow present (not written in v1).
   - Used by: `api` download helpers, `verify_report`, QA runner, `_reseal_for_signing` (reseal still needs a **writable local working copy**: if only S3 exists, download into the local path, reseal, re-put, update `html_uri` + sha).
2. **After generate / export success** (when flag on): `get_storage().put` with key = relative path under `DATA_DIR`; `report_store.set_fields(..., html_uri=uri)` (etc.).
3. **Signing contract unchanged:** `sha256` / Ed25519 cover sealed HTML bytes. After `_reseal_for_signing`, re-put exact new bytes.

**Object Lock (KD-10):** Production keeps `ATTESTRA_S3_OBJECT_LOCK=0`. If lock is later enabled, reseal cannot overwrite: use a new object key (content sha or generation token: `…-v{ver}-{sha12}.html`) and update Mongo `html_uri`. **Do not rely on `s3:DeleteObject` for reseal when Object Lock COMPLIANCE retention is enabled** — DeleteObject cannot remove locked versions; always new key + Mongo URI update.

4. **Download routes** — Prefer local file when present and non-sidecar; else load from `*_uri`. Use `Response(content=…)` when not a real path.

5. **Tests:** generate with flag on → `*_uri` set → local still full bytes → (PR-5) delete local → download + verify still OK → sign reseal → new/updated S3 object.

---

### Phase 3 — Raw scans to S3

#### Constraints

- Adapters (`runner/scanners/*.py`) and nested Docker mounts need real directories under `/data` ↔ host `ATTESTRA_DOCKER_HOST_DATA_DIR`.
- Auth material must not be uploaded (`auth_web/scan_auth.py` already keeps secrets out of `raw/` and sweeps legacy leaks).
- `raw_artifact_uri` remains a **path string** (KD-9). Optional `raw_storage_uri` for the `s3://` inventory pointer (fits well under 500 chars for the URI field if reused, or a new additive field).

#### Flow (KD-9)

Ordering is critical: `durable.py` still reads `result.raw_path` **after** hashing for check parsing, `write_checks_sidecar`, and `import_results` (~L414–437). Upload and sidecar rewrite must run only on the **success path after import**, never at hash time.

```mermaid
sequenceDiagram
  participant Adapter as Scanner adapter
  participant Local as /data/raw/scan-id/
  participant Durable as jobs/durable.py
  participant S3 as S3Storage
  participant Mongo as scan_runs

  Adapter->>Local: write report + logs (bind-mounted)
  Durable->>Durable: hash primary raw_path; raw_artifact_uri = local path; raw_sha256
  Note over Durable,Local: full local bytes still required
  Durable->>Local: parse checks / write_checks_sidecar / read_bytes for import
  Durable->>Durable: import_results(...); run.status = done; complete_job
  Durable->>S3: put primary bytes (reuse in-memory data from import)
  Durable->>S3: get(uri); require sha256(fetched) == raw_sha256
  alt verify OK
    Durable->>Mongo: optional raw_storage_uri = s3://…
    Durable->>Local: replace primary file with s3:// sidecar text
    opt prune extras
      Durable->>Local: delete bulky companions (same verify gate)
    end
  else verify fail
    Durable->>Local: leave full local bytes untouched
    Note over Durable,Mongo: soft-fail upload; scan stays done with local durability
  end
```

#### Implementation sketch

In `attestra/jobs/durable.py`, keep today’s hash → checks → `import_results` order unchanged. Add S3 work **only after** successful import on the path that sets `run.status = "done"` / `complete_job` (today ~L444–446), using the in-memory `data` already loaded for import (or an equivalent buffer captured **before** any sidecar rewrite).

**Do not** upload or replace the primary file at hash time (~L400). Failure, quarantine, cancel, and `import_results` exception paths must leave full local bytes untouched (no sidecar, no prune).

Success-path steps (when `ATTESTRA_RAW_UPLOAD=1`, or when `STORAGE=s3` and the flag is defaulted on):

1. Resolve `tenant_id` from engagement.
2. `put` primary report bytes under `tenants/{tid}/raw/scan-{id}/…` via `get_storage().put(key, data)` using the **in-memory** import buffer (preferred) so the file need not be re-read after checks sidecars.
3. **Also upload known companions (KD-11):** tool log files and checks sidecars under the same prefix (allowlisted names such as adapter `tool_log_name` / `write_checks_sidecar` outputs). Do **not** walk the whole `raw/scan-*` tree. **Exclude** deny-listed auth filenames from `auth_web/scan_auth.py`. Prefer uploading companions only after primary verify (step 4) succeeds.
4. **Verified round-trip before destroying local primary bytes (required, not optional):** `fetched = get(uri)` (full get, not head-only) and `sha256(fetched) == run.raw_sha256` (same digest as the in-memory `data`). On mismatch or get failure: leave local bytes as-is, leave `raw_storage_uri` unset, log a warning, and **soft-fail** (scan remains `done` with local durability). Do not replace with a sidecar that cannot be read back.
5. Only after step 4 succeeds: **Keep** `run.raw_artifact_uri = str(result.raw_path)` (local path). Set optional `run.raw_storage_uri = uri`. Replace the primary local file contents with the single-line `s3://…` sidecar text (mirrors evidence `_store`).
6. Companion prune (`ATTESTRA_RAW_PRUNE_LOCAL=1`) uses the **same** verified-get + sha gate (per object or rely on primary verify already done). **Never delete** the sidecar path that `raw_artifact_uri` points at.
7. Update direct filesystem assumptions: `automated_vapt/coverage/snapshot.py` and any `Path(raw_artifact_uri)` directory walks must use resolve helpers / `raw_storage_uri` / parent dir that still exists.

**Why Phase 1 alone is not enough for bare URIs:** even after `read_stored_bytes` follows `s3://` sidecars, `services._read_bytes` / `history._read_bytes` / `cert_expiry._read_bytes` all gate on `Path(path_str).is_file()`. Storing `s3://bucket/key` in Mongo skips that gate and returns `None`. KD-9 closes this.

#### Out of scope

Auth-secrets dir, Fernet credential store, signing keys, scanner image cache.

---

## API / Interface Changes

| Surface | Before | After |
|---------|--------|-------|
| `read_stored_bytes` / `read_evidence_bytes` | `mongo://` only | `mongo://` \| `s3://` sidecars via shared helper |
| `cert_expiry._read_bytes` / `proof/store.load_pair` | private / raw path read | delegate to shared helper |
| `Storage` protocol | unchanged | unchanged (`put`/`get`/`exists`) |
| `S3Storage.put` / `get` | put discards response; get accepts any bucket in URI | capture ETag; pin bucket on get/exists |
| `ArtifactRepository.register` | requires `gridfs_id` | `gridfs_id: Any \| None = None`; optional `backend`/`etag`/`bucket` |
| Report Mongo doc | `path`, `pdf_path`, `docx_path` local strings | + `html_uri`/`pdf_uri`/`docx_uri`; path fields stay local working paths |
| `api._report_file` | local `Path` required | resolve local or `*_uri` bytes (PR-5) |
| `scan_runs.raw_artifact_uri` | local path string | **still** local path (sidecar contents after upload); optional `raw_storage_uri` |
| HTTP download APIs | unchanged URLs | same routes; body may come from S3 |

### PR-2 concrete registration API sketch

```python
# ArtifactRepository.register — additive signature
def register(
    self,
    uri: str,
    sha256: str,
    *,
    gridfs_id: Any | None = None,  # required None for S3; ObjectId for GridFS
    tenant_id: int | None = None,
    content_type: str = "application/octet-stream",
    key: str = "",
    size: int = 0,
    backend: str = "gridfs",  # "gridfs" | "s3" | "local"
    etag: str = "",
    bucket: str = "",
) -> dict[str, Any]:
    ...

# S3Storage.put — capture response; soft-fail register at call site
def put(self, key: str, data: bytes) -> str:
    ...
    resp = self.client.put_object(Bucket=self.bucket, Key=key, Body=data, **extra)
    uri = f"s3://{self.bucket}/{key}"
    try:
        from attestra.persistence.mongo.repositories.ops import ArtifactRepository
        ArtifactRepository(get_db()).register(
            uri,
            hashlib.sha256(data).hexdigest(),
            gridfs_id=None,
            backend="s3",
            etag=(resp.get("ETag") or "").strip('"'),
            bucket=self.bucket,
            key=key,
            size=len(data),
        )
    except Exception:
        log.warning("artifact register failed", uri=uri, exc_info=True)  # soft-fail
    return uri

def get(self, uri: str) -> bytes:
    bucket, key = self._parse(uri)
    if bucket != self.bucket:
        raise StorageError(f"refusing cross-bucket get: {bucket}")
    ...
```

Who calls register: **`S3Storage.put`** (mirrors `MongoStorage.put` which already registers). Soft-fail behavior matches “put succeeded even if metadata row failed”; GridFS path today fails hard on register conflict for overwrite — keep GridFS write-once semantics; only the *new* S3 register path soft-fails unexpected DB errors so S3 durability is not blocked by Atlas blips. Document that difference in the PR.

---

## Data Model Changes

### Mongo `artifacts` collection

- `gridfs_id`: optional (null for S3).
- New optional fields: `backend: "gridfs"|"s3"|"local"`, `etag`, `bucket`.
- Migration: additive; no rewrite of existing rows.
- **Motivation:** today’s retention purge only `_unlink`s local paths, orphaning GridFS; registration for both backends enables PR-7 to delete blob bytes by inventory URI.

### Mongo `reports`

- Additive fields: `html_uri`, `pdf_uri`, `docx_uri` (strings, nullable) via `report_store.set_fields` (no hard schema migration required).
- `path` / `pdf_path` / `docx_path` remain absolute local working paths with **full sealed bytes** (KD-4). No URI-text overwrite of these files in v1.
- No destructive migration.

### `scan_runs`

- `raw_artifact_uri`: remains filesystem path (KD-9).
- Optional additive `raw_storage_uri` for `s3://…` inventory.
- No destructive migration.

### Sidecars on EBS

- Evidence/imports: `_store` writes `mongo://` or `s3://` sidecar text for non-local backends.
- Raw (Phase 3): primary file becomes `s3://` sidecar after upload; path string in Mongo unchanged.
- Reports (v1): **no** sidecars; durability via `*_uri` + local full bytes.

---

## Alternatives Considered

### A1 — One-time GridFS → S3 copy before enabling `STORAGE=s3`

- **Pros:** Single URI scheme in steady state; smaller dual-read surface.
- **Cons:** Long migration job; failure mid-copy; rollback harder; blocks Phase 1.
- **Rejected** for Phase 1 in favor of dual-read forever (KD-1). Optional later tool.

### A2 — Reports S3-only (no local working copy)

- **Pros:** Simplest durability story; EBS truly scratch.
- **Cons:** Breaks `_reseal_for_signing` and atomic readonly write patterns; Object Lock conflicts; every verify hits S3 latency.
- **Rejected** as primary approach; dual-write (KD-3/KD-4) preferred.

### A3 — Sync agent / sidecar container (`aws s3 sync /data …`) instead of in-app puts

- **Pros:** No app code for reports/raw.
- **Cons:** Race with signing; no content-addressed keys; auth-secrets risk if sync root is `/data`; no tenant-aware keys; harder authz/audit.
- **Rejected** for engagement artifacts; optional EBS snapshot/sync remains a **backup** complement only.

### A4 — Store only sha in Mongo and content-address all bytes in S3 without sidecars

- **Pros:** Clean CAS.
- **Cons:** Large refactor of ORM path fields, downloads, and tenant path checks.
- **Deferred**; current sidecar + key layout is incremental.

### A5 — Store bare `s3://` in `raw_artifact_uri` and teach every `_read_bytes` to accept URIs

- **Pros:** Mongo field is self-describing; no sidecar needed after prune.
- **Cons:** Must update `services`, `history`, `cert_expiry`, coverage snapshot, and any future `is_file()` gate in the same PR; easy to miss; diverges from evidence `_store` pattern.
- **Rejected** for Phase 3 v1 in favor of KD-9 (local path + sidecar). May revisit once all readers use a single resolve entrypoint that accepts both paths and URIs.

---

## Security & Privacy Considerations

| Threat | Mitigation |
|--------|------------|
| Cross-tenant evidence read via crafted `s3://` sidecar | Tenant prefix check on key (`tenants/{tid}/`); sidecar path must sit under tenant DATA_DIR roots |
| Cross-bucket SSRF-style get | `S3Storage.get` / `exists` allow only configured `ATTESTRA_S3_BUCKET` (today `_parse` accepts any bucket — fixed in PR-2) |
| Public bucket exposure | Block Public Access; no presigned public URLs in this design; API authz unchanged |
| Credential leak to S3 | Explicit non-goal; auth-secrets and Fernet store stay under `/data`; raw upload exclude lists |
| Static AWS keys in `.env` | Forbidden; document instance-role-only; refuse documenting `AWS_ACCESS_KEY_ID` in prod matrix |
| Object Lock / immutability vs reseal | Default Object Lock off; if on, new object keys per sealed generation — **do not rely on DeleteObject** under COMPLIANCE retention |
| Malicious overwrite | Existing write-once refuse-on-different-bytes in `S3Storage.put` |
| IMDS credential theft from container | Existing prod posture (`read_only` API, no new host mounts); out of scope beyond not adding static keys |

Data classification: evidence and reports may contain sensitive findings and screenshots—bucket encryption (SSE-S3 or SSE-KMS) required as in EC2 runbook.

---

## Observability

| Signal | Approach |
|--------|----------|
| Logs | Structured JSON (`ATTESTRA_LOG_JSON=1`): `storage_backend`, `storage_op=put|get`, `key` (not full signed URL), `bytes`, `tenant_id`, `duration_ms`, `error` |
| Metrics (if `ATTESTRA_METRICS_ENABLED`) | Counters: `attestra_storage_put_total{backend,result}`, `attestra_storage_get_total`; histogram latency; gauge optional |
| Alerts | Sustained put/get failure rate; IMDS/S3 AccessDenied spikes after deploy |
| Audit | Existing `evidence.download`, `report.download`, `report.sign` events unchanged; optional `storage.put` detail in audit for reports |
| Health | Extend optional ready check: `head_bucket` or cached S3 connectivity when `STORAGE=s3` (fail soft on worker if desired—avoid flapping API ready on transient S3 blips; prefer metrics over hard ready dependency) |

Latency targets (EC2 same-region as bucket): evidence get p95 &lt; 500 ms for ≤5 MiB; report HTML get p95 &lt; 1 s for ≤2 MiB. Large raw trees: async upload already on worker path; do not block API.

---

## Rollout Plan

### Feature flags / env matrix

| Variable | Now (pre-Phase 1) | After Phase 1 (PR-1..2, still mongo) | After PR-3 evidence cutover | After PR-4 (writers only) | After PR-5 (resolve) | After Phase 3 (PR-6) |
|----------|-------------------|--------------------------------------|-----------------------------|---------------------------|----------------------|----------------------|
| `ATTESTRA_STORAGE` | `mongo` | `mongo` | `s3` | `s3` | `s3` | `s3` |
| `ATTESTRA_S3_BUCKET` | unset or unused | may set unused | `attestra-prod-s3` | same | same | same |
| `ATTESTRA_S3_ENDPOINT` | empty | empty | empty | empty | empty | empty |
| `ATTESTRA_S3_OBJECT_LOCK` | `0` | `0` | `0` | `0` | `0` (unless legal) | `0` |
| `ATTESTRA_REPORTS_TO_STORAGE` | n/a | n/a | n/a | **`0` (mandatory default)** | `1` (may default on with `STORAGE=s3`) | `1` |
| `ATTESTRA_RAW_UPLOAD` | n/a | n/a | n/a | n/a | n/a | `1` |
| `ATTESTRA_RAW_PRUNE_LOCAL` | n/a | n/a | n/a | n/a | n/a | `0` initially |
| Secrets / Fernet / signing | local | local | local | local | local | local |

Compose: **no structural change required** beyond env values already wired in `compose.yaml` / `compose.prod.yaml`. Confirm production image installs boto3 (already in main deps + lock).

### Staged EC2 verification checklist

1. **IAM / bucket:** `aws sts get-caller-identity`; put/get `_healthcheck/ec2.txt` as in `docs/EC2_DOCKER_PRODUCTION.md`.
2. **Deploy Phase 1 image** with `STORAGE=mongo` first — confirm regression: GridFS evidence still downloads; proof replay + cert expiry OK. (**Mandatory before any s3 flip.**)
3. **Flip `STORAGE=s3`** (PR-3 / ops), recreate api/workers (**not** `down -v`).
4. Upload new screenshot evidence → sidecar is `s3://attestra-prod-s3/tenants/…` → API download + report embed OK.
5. Download **legacy** `mongo://` evidence OK.
6. **Phase 2:** enable `ATTESTRA_REPORTS_TO_STORAGE=1` only after PR-5; generate report → `*_uri` set → local full bytes remain → `mv` local aside → sealed download + verify hash OK → sign → verify signature OK.
7. **Phase 3:** run scan → import succeeds → S3 put + verified get matches `raw_sha256` → `raw_artifact_uri` still a local path whose file is now an `s3://` sidecar → history/TLS/cert readers OK → optional prune of companions. Force a bad put (or mock get mismatch) and confirm local full bytes remain and scan still `done`.
8. **Recreate stress:** `docker compose … up -d --build --force-recreate` → evidence/reports/raw still resolvable from Atlas+S3.

### Data retention on recreate

| Store | Survives `up --build --force-recreate`? | Survives `down` (no `-v`)? | Survives `down -v`? |
|-------|----------------------------------------|----------------------------|---------------------|
| Atlas | Yes | Yes | Yes |
| S3 | Yes | Yes | Yes |
| Bind `/opt/attestra/data` | Yes | Yes | **Yes** (bind mount ≠ named volume; `-v` does not delete host bind data, but operators must still never wipe `/opt/attestra/data` casually) |
| Named Docker volumes (if any) | Yes | Yes | **No** |

**Runbook rules:** never `docker compose down -v` on prod; never `rm -rf /opt/attestra/data` without backup; prefer `up -d --build --force-recreate`.

### Backup (transition + steady state)

- Atlas continuous backup / PITR.
- S3 versioning (+ optional replication).
- Optional EBS snapshot of `/opt/attestra/data` during dual-write transition (covers unmigrated local reports/raw).
- Existing `attestra` backup/mongo_backup paths remain for metadata/GridFS until GridFS usage drains.

### Rollback

1. Set `ATTESTRA_STORAGE=mongo` (and disable `ATTESTRA_RAW_UPLOAD` / `ATTESTRA_REPORTS_TO_STORAGE`).
2. Recreate api/workers.
3. Dual-read continues to serve historical `s3://` objects as long as bucket + IAM remain.
4. New writes return to GridFS; reports fall back to local-only writers when report flag is off.

---

## Risks

| Risk | Severity | Mitigation |
|------|----------|------------|
| Missed call site that reads paths without sidecar follow | High | Grep-complete PR-1 checklist (`mongo://`, `Path(ev.path).read_bytes`, `cert_expiry`, `proof/store`); delete duplicate URI logic |
| PR-4 writers without PR-5 resolve | High | Flag default 0; forbid local→sidecar replacement until PR-5; KD-4 |
| Bare `s3://` in `raw_artifact_uri` | High | KD-9: path + sidecar only |
| Sidecar rewrite before import_results / checks | High | Upload + sidecar only after `status=done` success path; failure paths leave full local bytes |
| Sidecar without verified S3 round-trip | High | Require `get(uri)` + `sha256 == raw_sha256` before replacing primary bytes; soft-fail upload on mismatch |
| Object Lock blocks reseal overwrite | Low (KD-10: lock off) | Keep `ATTESTRA_S3_OBJECT_LOCK=0`; if enabled later, versioned keys and do not rely on DeleteObject |
| Large raw tree upload time / worker timeout | Medium | Upload primary report first; tree upload best-effort; prune optional |
| Partial Phase 2 (HTML in S3, PDF local only) | Low | Same put helper for all three formats in one PR |
| Accidental sync of auth-secrets | High | Never sync whole `/data`; upload allowlisted prefixes only |
| Latency regression on every evidence embed in reports | Medium | Sidecar follow only when needed; S3 same-region |
| Retention orphans GridFS/S3 | Medium | PR-7 deletes by artifacts inventory for both backends |

---

## Open Questions

1. ~~Should Phase 2 introduce explicit `html_uri` Mongo fields, or only sidecars overwriting local files after sign?~~ **Closed (KD-4):** additive `html_uri`/`pdf_uri`/`docx_uri` + local working copies with full bytes; no path overwrite with URI text in v1.
2. ~~Is Object Lock required by customer/compliance for `attestra-prod-s3` in the next 90 days?~~ **Closed (KD-10):** not required; keep `ATTESTRA_S3_OBJECT_LOCK=0`. Versioned keys remain the path if lock is enabled later.
3. ~~Raw upload: primary file only vs full directory tree including tool logs?~~ **Closed (KD-11):** primary report file + known tool logs / checks sidecars; no full-tree upload; exclude deny-listed auth filenames.
4. ~~Do we want a feature flag `ATTESTRA_REPORTS_TO_STORAGE` separate from `ATTESTRA_STORAGE`?~~ **Closed:** yes. Default **`0` until PR-5 merges**; afterward may default on when `STORAGE=s3`. Enables evidence-on-S3 before report puts without breaking downloads.
5. ~~Retention purge: should purge delete S3 objects by URI?~~ **Closed for intent:** yes in PR-7; also delete GridFS via artifacts inventory where registered (today’s purge orphans GridFS). Dry-run remains default.

All previously open operator decisions (Object Lock, raw upload scope) were confirmed by the operator on **2026-12-04**. No open questions remain blocking implementation.

---

## References

- `attestra/storage/__init__.py#get_storage`, `attestra/storage/s3.py#S3Storage`, `attestra/storage/mongo.py#MongoStorage`
- `attestra/services.py#_store`, `read_stored_bytes`, `read_evidence_bytes`, `_read_bytes`
- `attestra/cert_expiry.py#_read_bytes`, `attestra/history.py#_read_bytes`, `attestra/proof/store.py#load_pair`
- `attestra/reports/render.py#generate_report`, `_reseal_for_signing`, `verify_report`
- `attestra/reports/export.py#to_pdf`, `to_docx`, `_atomic_write_readonly`
- `attestra/reports/qa/checks.py` (mongo:// special-cases)
- `attestra/api.py#_report_file`, `download_sealed_report`, `download_report_export`
- `attestra/jobs/durable.py` (hash → checks → import_results → status=done; Phase 3 upload hooks after done)
- `attestra/ops/retention.py#_unlink`
- `attestra/persistence/mongo/repositories/ops.py#ArtifactRepository`
- `docs/PRODUCTION_REMEDIATION_PLAN.md` DATA-002
- `docs/EC2_DOCKER_PRODUCTION.md`, `.env.production.example`, `docs/ENVIRONMENT_CONFIGURATION.md`
- `compose.yaml`, `compose.prod.yaml`
- `deploy/terraform` S3 data bucket pattern (EKS/IRSA)
- `lat.md/architecture.md` § Evidence integrity, § EC2 Docker Compose production

---

## PR Plan

Incremental, each PR independently reviewable and mergeable. Later PRs depend on earlier ones only where noted.

### PR-1 — Storage URI resolution (foundation)

- **Title:** `fix(storage): dual-read mongo:// and s3:// sidecars for evidence`
- **Files/components:**
  - `attestra/storage/resolve.py` (new)
  - `attestra/services.py` (`read_stored_bytes`, `read_evidence_bytes`)
  - `attestra/cert_expiry.py` (delete duplicate URI follow; use shared helper)
  - `attestra/proof/store.py` (`load_pair` → `read_stored_bytes` / `read_evidence_bytes`)
  - `attestra/reports/qa/checks.py` (extend / replace `mongo://`-only branches)
  - unit tests
- **Dependencies:** none
- **Description:** Scheme-dispatch helper; tenant prefix checks for `s3://`; grep-complete cleanup of duplicate `mongo://` logic. **No env cutover in this PR — do not set `ATTESTRA_STORAGE=s3` in the same commit.** Enables safe evidence cutover later without report/raw work.

### PR-2 — S3 put hardening + optional artifacts registration

- **Title:** `feat(storage): register S3 artifacts metadata; bucket pin on get`
- **Files/components:** `attestra/storage/s3.py` (capture ETag; pin bucket on get/exists; soft-fail register), `attestra/persistence/mongo/repositories/ops.py` (`gridfs_id: Any | None = None`, `backend`/`etag`/`bucket`), tests
- **Dependencies:** PR-1 preferred (not hard-required)
- **Description:** Concrete API as sketched above. Inventory enables PR-7 for both S3 and (existing) GridFS orphans. Soft-fail S3 register on unexpected DB errors so put durability wins.

### PR-3 — Docs + EC2 cutover for evidence-only S3

- **Title:** `docs(ec2): enable ATTESTRA_STORAGE=s3 after evidence reader fix`
- **Files/components:** `docs/EC2_DOCKER_PRODUCTION.md`, `.env.production.example`, **`docs/ENVIRONMENT_CONFIGURATION.md`** (EC2 Compose: instance role + IMDS; EKS: IRSA), `lat.md/architecture.md` / `lat.md/interfaces.md`, `README.md` env table if needed
- **Dependencies:** PR-1 merged and verified on EC2 **with `STORAGE=mongo` first** (checklist step 2 mandatory)
- **Description:** Update “keep mongo until…” guidance; verification checklist; dual-read / rollback notes; clarify IRSA vs instance role. No code behavior change.

### PR-4 — Report bytes dual-write to storage (DATA-002 writers)

- **Title:** `feat(reports): put sealed HTML/PDF/DOCX via get_storage()`
- **Files/components:** `attestra/reports/render.py`, `attestra/reports/export.py` (prefer `_atomic_write_readonly` for generate), `report_store` field helpers for `html_uri`/`pdf_uri`/`docx_uri`, `ATTESTRA_REPORTS_TO_STORAGE` (default **0**)
- **Dependencies:** PR-1; PR-2 nice-to-have
- **Description:** **Dual-write only:** keep full local bytes always; put to S3 when flag on; set `*_uri`. **Never** replace local report files with URI-text sidecars in this PR. Downloads continue to work via existing `Path` readers.

### PR-5 — Report download / verify / QA / sign resolve from storage

- **Title:** `feat(reports): serve and verify sealed reports from S3 when local missing`
- **Files/components:** `attestra/api.py` (`_report_file` / payload helper, sealed/export downloads), `verify_report`, `_reseal_for_signing`, `reports/qa/runner.py`, tests for delete-local-then-download
- **Dependencies:** PR-4
- **Description:** Completes DATA-002. After this merges, `ATTESTRA_REPORTS_TO_STORAGE` may default on with `STORAGE=s3`. Reseal downloads working copy if needed; re-puts sealed bytes; Object Lock → new key (no DeleteObject reliance).

### PR-6 — Raw scan upload after success

- **Title:** `feat(scans): upload raw artifacts to S3; keep raw_artifact_uri as local sidecar path`
- **Files/components:** `attestra/jobs/durable.py`, fix direct `Path(raw_artifact_uri)` readers (`automated_vapt/coverage/snapshot.py`, etc.), optional `raw_storage_uri`, `ATTESTRA_RAW_UPLOAD` / `ATTESTRA_RAW_PRUNE_LOCAL`, tests
- **Dependencies:** **PR-1 only** (hard). May proceed in parallel with PR-4/PR-5 after PR-1 (preferably after PR-3 evidence cutover so `STORAGE=s3` is live).
- **Description:** Local write unchanged for Docker mounts. **After** checks + successful `import_results` / `status=done` only: put in-memory primary bytes, **verify** `get`+`raw_sha256`, then rewrite primary file as `s3://` sidecar (**KD-9**). Also upload **known** tool logs / checks sidecars (**KD-11**); no full-tree walk; exclude deny-listed auth filenames. Soft-fail upload on verify mismatch (keep local bytes). Failure/quarantine/import-error paths never touch sidecar/prune. Prune companions opt-in default off under the same verify gate. Object Lock remains off (**KD-10**).

### PR-7 — Retention / purge understands storage URIs (follow-up)

- **Title:** `feat(ops): purge expired S3 and GridFS artifacts by inventory URI`
- **Files/components:** `attestra/ops/retention.py`, artifact inventory usage, tests
- **Dependencies:** PR-2, PR-6
- **Description:** Today `_unlink` only removes local files, orphaning GridFS (and soon S3). Extend purge to delete S3 objects and optionally GridFS objects via `artifacts` inventory when rows expire. Keep dry-run default.

### Suggested merge order

```text
PR-1 → PR-2 → PR-3 (evidence cutover)
         ↘
           PR-6 (raw)     } parallel after PR-1
         ↗
PR-4 → PR-5 (reports)     } serial with each other
PR-7 after PR-2 + PR-6
```

Linear fallback if preferred: `PR-1 → PR-2 → PR-3 → PR-4 → PR-5 → PR-6 → PR-7`.

Phases map as: **Phase 1 = PR-1..3**, **Phase 2 = PR-4..5**, **Phase 3 = PR-6** (+ PR-7 ops closure).
