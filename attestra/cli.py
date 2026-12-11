"""Command-line interface: `attestra --help`."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date, timedelta
from pathlib import Path

# Load the local .env (repo root or current folder) BEFORE any attestra module
# reads os.environ, so `attestra serve` and `attestra worker` pick up APP_ENV,
# BYPASS_*, SUBSCRIPTION_SERVICE, ATTESTRA_IMAGE_* etc. without $env: lines.
# Real environment variables still win. Skipped under pytest so tests keep
# their own environment; set ATTESTRA_DOTENV=0 to disable, or
# ATTESTRA_ENV_FILE=<path> to use a different file.
if "pytest" not in sys.modules:
    from attestra.env_loader import load_env_file as _load_env_file

    _load_env_file()

from attestra import audit, db, services
from attestra.reports import (
    approve_report,
    generate_report,
    qa_approve,
    qa_reject,
    sign_report,
    submit_report,
    verify_report,
)

FIXTURES = Path(__file__).resolve().parent.parent / "tests" / "fixtures"


def _print(obj) -> None:
    print(json.dumps(obj, indent=2, default=str))


def _init_identity_db() -> None:
    """Open the MongoDB store (users, API keys, memberships, invites live there)."""
    from attestra.persistence.mongo.client import init_mongo

    try:
        init_mongo()
    except Exception as exc:  # noqa: BLE001 - surface a clear operator hint, then re-raise shape
        # @lat: [[architecture#Local Docker Compose]]
        msg = str(exc)
        if "mongo:27017" in msg or "ServerSelectionTimeoutError" in type(exc).__name__:
            from attestra.persistence.mongo import config as mongo_config

            print(
                "error: cannot reach MongoDB for user/identity commands "
                f"(hint: {mongo_config.classify_connection_error(exc)}).\n"
                "Docker Compose uses the external MongoDB Atlas URI from ATTESTRA_MONGODB_URI. "
                "Either run the command inside the API container:\n"
                "  docker compose exec api attestra user add admin --role admin "
                '--password "YourStrongPass1"\n'
                "or set the same ATTESTRA_MONGODB_URI (mongodb+srv://...) in this shell and make "
                "sure this machine's IP is on the Atlas Network Access list. "
                "directConnection=true applies only to a local single-node replica set, never Atlas.",
                file=sys.stderr,
            )
            sys.exit(2)
        raise


def _resolve_actor(args) -> tuple[str, int | None]:
    """Return (actor name, user_id) for CLI writes.

    Prefer ``--api-key`` / ``ATTESTRA_API_KEY``. Offline local CLI falls back to
    ``--user`` (username) or the legacy ``--actor`` string with no user id.
    """
    raw_key = getattr(args, "api_key", None) or os.environ.get("ATTESTRA_API_KEY")
    if raw_key:
        from attestra.auth.keys import authenticate_api_key

        with db.session() as s:
            principal = authenticate_api_key(s, raw_key)
        if not principal:
            print("error: invalid or revoked API key", file=sys.stderr)
            sys.exit(2)
        return principal.actor, principal.user_id
    username = getattr(args, "user", None)
    if username:
        from sqlalchemy import select

        from attestra.models import User

        with db.session() as s:
            user = s.scalar(select(User).where(User.username == username.strip().lower()))
            if not user or not user.active:
                print(f"error: unknown user {username!r}", file=sys.stderr)
                sys.exit(2)
            return user.username, user.id
    return getattr(args, "actor", None) or "cli", None


def cmd_init(args) -> None:
    from attestra import config
    from attestra.bootstrap import init_persistence

    config.validate_runtime_config()
    try:
        backend = init_persistence(use_migrations=True)
        # Migrate must prove the (Atlas) database is writable and transaction-capable even when
        # no migration is pending, so a read-only user or no writable primary exits non-zero.
        from attestra.persistence.mongo.health import require_transactions_capable, verify_writable

        verify_writable()
        require_transactions_capable()
    except Exception as exc:  # noqa: BLE001 - sanitized operator message, non-zero exit
        from attestra.persistence.mongo import config as mongo_config

        target = mongo_config.describe_uri()
        print(
            f"error: MongoDB init failed ({type(exc).__name__}): "
            f"{mongo_config.redact_uri(str(exc))[:500]}\n"
            f"hint: {mongo_config.classify_connection_error(exc)}; "
            f"target scheme={target['scheme']} hosts={target['hosts']} db={mongo_config.MONGODB_DB}",
            file=sys.stderr,
        )
        sys.exit(1)
    print("MongoDB ready." if backend == "mongo" else "Database ready.")


def cmd_user_add(args) -> None:
    from attestra.auth.keys import create_user

    _init_identity_db()
    with db.session() as s:
        user = create_user(
            s,
            username=args.username,
            role=args.role,
            password=args.password,
            display_name=args.display_name or args.username,
            tenant_id=args.tenant_id,
        )
        print(f"user #{user.id} {user.username} role={user.role}")


def cmd_user_set_password(args) -> None:
    import getpass

    from attestra.persistence.mongo.adapters import _db
    from attestra.users.mongo_service import set_password

    password = args.password
    if password is None:
        password = getpass.getpass(f"New password for {args.username}: ")
        if getpass.getpass("Type it again: ") != password:
            print("error: the two passwords do not match", file=sys.stderr)
            sys.exit(2)
    try:
        actor = f"cli:{getpass.getuser()}"
    except Exception:  # noqa: BLE001 - no login name on this host
        actor = "cli"
    _init_identity_db()
    try:
        user = set_password(_db(), args.username, password, actor=actor)
        name, active = user["username"], user.get("active", True)
    except (services.ServiceError, LookupError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
    print(f"Password updated for {name}.")
    if not active:
        print("Note: this account is disabled, so it can't sign in until an admin enables it.")


def _resolve_principal(args):
    """Return a Principal from --api-key / ATTESTRA_API_KEY or --user (required)."""
    from attestra.auth.keys import Principal, authenticate_api_key

    raw_key = getattr(args, "api_key", None) or os.environ.get("ATTESTRA_API_KEY")
    if raw_key:
        with db.session() as s:
            principal = authenticate_api_key(s, raw_key)
        if not principal:
            print("error: invalid or revoked API key", file=sys.stderr)
            sys.exit(2)
        return principal
    username = getattr(args, "user", None)
    if username:
        from sqlalchemy import select

        from attestra.models import User

        with db.session() as s:
            user = s.scalar(select(User).where(User.username == username.strip().lower()))
            if not user or not user.active:
                print(f"error: unknown user {username!r}", file=sys.stderr)
                sys.exit(2)
            return Principal(
                user_id=user.id,
                username=user.username,
                display_name=user.display_name,
                role=user.role,
                tenant_id=user.tenant_id,
            )
    print("error: --api-key or --user is required", file=sys.stderr)
    sys.exit(2)


def cmd_key_create(args) -> None:
    from sqlalchemy import select

    from attestra.auth.keys import create_api_key
    from attestra.models import User

    _init_identity_db()
    with db.session() as s:
        user = s.scalar(select(User).where(User.username == args.username.strip().lower()))
        if not user:
            print(f"error: unknown user {args.username!r}", file=sys.stderr)
            sys.exit(2)
        row, raw = create_api_key(s, user)
        print(f"api key #{row.id} prefix={row.prefix}")
        print(raw)
        print("Store this key now; it will not be shown again.", file=sys.stderr)


def cmd_key_list(args) -> None:
    from attestra.auth.keys import list_api_keys

    _init_identity_db()
    with db.session() as s:
        rows = list_api_keys(s, username=args.username)
    if not rows:
        print("No API keys found.")
        return
    for row in rows:
        print(
            f"#{row['id']} user={row['username']} prefix={row['prefix']} "
            f"status={row['status']} created={row['created_at']} "
            f"revoked={row['revoked_at'] or '-'} last_used={row['last_used_at'] or '-'}"
        )


def cmd_key_revoke(args) -> None:
    from attestra.auth.keys import revoke_api_key

    _init_identity_db()
    actor, _ = _resolve_actor(args)
    try:
        with db.session() as s:
            row = revoke_api_key(s, args.key_id, actor=actor)
            kid, prefix, revoked = row.id, row.prefix, row.revoked_at
    except LookupError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
    print(f"api key #{kid} prefix={prefix} revoked_at={revoked}")


def cmd_user_disable(args) -> None:
    from attestra.persistence.mongo.adapters import _db
    from attestra.users.mongo_service import disable_by_username
    from attestra.users.service import UserAdminError

    _init_identity_db()
    principal = _resolve_principal(args)
    try:
        user = disable_by_username(_db(), principal, args.username)
        name, active = user["username"], user.get("active", True)
    except (UserAdminError, LookupError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)
    print(f"user {name} disabled (active={active}).")


def cmd_migrate_storage(args) -> None:
    """Move legacy DATA_DIR/{evidence,imports,reports} into tenants/<id>/."""
    from sqlalchemy import select

    from attestra import config
    from attestra.models import Engagement, Report

    db.init(use_migrations=True)
    config.ensure_dirs()
    moved = 0
    with db.session() as s:
        for eng in s.scalars(select(Engagement)):
            tid = eng.tenant_id
            dest_root = config.DATA_DIR / "tenants" / str(tid)
            for sub in ("evidence", "imports", "reports"):
                legacy = config.DATA_DIR / sub
                if not legacy.is_dir():
                    continue
                dest = dest_root / sub
                dest.mkdir(parents=True, exist_ok=True)
                for path in legacy.iterdir():
                    if not path.is_file():
                        continue
                    target = dest / path.name
                    if not target.exists():
                        target.write_bytes(path.read_bytes())
                        target.chmod(0o444)
                        moved += 1
            for r in s.scalars(select(Report).where(Report.engagement_id == eng.id)):
                old = Path(r.path)
                if "tenants" in old.parts:
                    continue
                new = dest_root / "reports" / old.name
                if old.exists() and not new.exists():
                    new.parent.mkdir(parents=True, exist_ok=True)
                    new.write_bytes(old.read_bytes())
                    new.chmod(0o444)
                    r.path = str(new)
                    moved += 1
    print(f"migrate-storage: {moved} file(s) placed under tenants/")


def cmd_import(args) -> None:
    actor, _ = _resolve_actor(args)
    data = Path(args.file).read_bytes()
    with db.session() as s:
        run = services.import_results(s, args.engagement, tool=args.tool, filename=Path(args.file).name, data=data, actor=actor)
        _print({"import_run": run.id, "new": run.new_findings, "merged": run.updated_findings, "sha256": run.sha256})


def cmd_scan(args) -> None:
    """Queue a security testing scan through the same gate as the UI."""
    actor, _ = _resolve_actor(args)
    with db.session() as s:
        run = services.request_scan(
            s,
            args.engagement,
            asset_id=args.asset,
            tool=args.tool,
            profile=args.profile,
            actor=actor,
        )
        out = {"scan_run": run.id, "status": run.status, "requested_by": run.requested_by}
        if run.refuse_reason:
            out["refuse_reason"] = run.refuse_reason
        _print(out)


def cmd_enrich(args) -> None:
    actor, _ = _resolve_actor(args)
    meta = {}
    if getattr(args, "refresh", False):
        from attestra.ops.feeds import load_cached_feeds, refresh_feeds

        meta = refresh_feeds()
        kev, epss = load_cached_feeds()
    else:
        kev = Path(args.kev).read_bytes() if args.kev else None
        epss = Path(args.epss).read_bytes() if args.epss else None
    with db.session() as s:
        result = services.enrich(s, kev_json=kev, epss_csv=epss, actor=actor)
        if meta:
            result["catalog"] = {k: meta.get(k) for k in ("kev_date", "epss_date", "kev_fetched_at", "epss_fetched_at")}
        _print(result)


def cmd_intel_refresh(args) -> None:
    from attestra.ops.feeds import refresh_feeds

    _print(refresh_feeds())  # raises FeedError on a rejected feed; the last good copy is kept


def cmd_intel_status(args) -> None:
    from attestra.intel import feed_store

    _print(feed_store.status())


def cmd_purge(args) -> None:
    from attestra.ops.retention import purge_expired

    db.init(use_migrations=True)
    actor, _ = _resolve_actor(args)
    with db.session() as s:
        _print(purge_expired(s, dry_run=not args.execute, actor=actor))


def cmd_cert_expiry_check(args) -> None:
    """Daily job: alert on saved cert end dates (no new network)."""
    from datetime import date

    from attestra.cert_expiry import run_daily_cert_alerts

    db.init(use_migrations=True)
    actor, _ = _resolve_actor(args)
    today = date.fromisoformat(args.today) if getattr(args, "today", None) else None
    with db.session() as s:
        _print(run_daily_cert_alerts(s, today=today, actor=actor))


def cmd_checklist_sync(args) -> None:
    """Backfill automatic checklist statuses from completed imports / automated runs."""
    from attestra.auth_web import checklist_auto

    db.init(use_migrations=True)
    with db.session() as s:
        _print(checklist_auto.sync_engagement(s, int(args.engagement), dry_run=bool(args.dry_run)))


def cmd_sla_alert_check(args) -> None:
    """Daily job: email once per open finding past its SLA due date."""
    from datetime import date

    from attestra.alerts.service import run_sla_missed_alerts

    db.init(use_migrations=True)
    actor, _ = _resolve_actor(args)
    today = date.fromisoformat(args.today) if getattr(args, "today", None) else None
    with db.session() as s:
        _print(run_sla_missed_alerts(s, today=today, actor=actor))


def cmd_backup(args) -> None:
    from attestra.ops.backup import backup

    db.init(use_migrations=True)
    _print(backup(args.dest))


def cmd_restore(args) -> None:
    from attestra.ops.backup import restore

    _print(restore(args.source))


def cmd_findings(args) -> None:
    with db.session() as s:
        for f in services.list_findings(s, args.engagement, args.status):
            print(f"F-{f.id:<4} {f.severity:<8} risk {f.risk_score:5.1f} {'KEV ' if f.kev else '    '}{f.status:<14} {f.title[:60]}  [{f.location[:50]}]")


def cmd_transition(args) -> None:
    actor, _ = _resolve_actor(args)
    with db.session() as s:
        f = services.transition(s, args.finding, to=args.to, note=args.note, actor=actor)
        print(f"F-{f.id} -> {f.status}")


def cmd_compliance(args) -> None:
    with db.session() as s:
        for r in services.compliance(s, args.engagement, args.framework):
            mark = "*" if r.confirmed else " "
            print(f"{r.ref:<12} {r.status:<13}{mark} {(r.mapping_strength or '-'):<8} {r.title[:60]}")
        print("\n* = confirmed by an assessor; others are proposed. Third column: CWE mapping strength.")


def cmd_report(args) -> None:
    actor, user_id = _resolve_actor(args)
    with db.session() as s:
        r = generate_report(s, args.engagement, kind=args.kind, framework=args.framework or "", actor=actor, user_id=user_id)
        _print({"report": r.id, "version": r.version, "path": r.path, "sha256": r.sha256, "status": r.status})


def cmd_approve(args) -> None:
    actor, user_id = _resolve_actor(args)
    with db.session() as s:
        r = approve_report(s, args.report, actor=actor, user_id=user_id)
        _print({"report": r.id, "status": r.status, "approved_by": r.approved_by, "signature": r.signature})


def cmd_submit(args) -> None:
    actor, user_id = _resolve_actor(args)
    with db.session() as s:
        r = submit_report(s, args.report, actor=actor, user_id=user_id)
        _print({"report": r.id, "status": r.status})


def cmd_qa_approve(args) -> None:
    actor, user_id = _resolve_actor(args)
    with db.session() as s:
        r = qa_approve(s, args.report, actor=actor, user_id=user_id)
        _print({"report": r.id, "status": r.status, "qa_by": r.qa_by})


def cmd_qa_reject(args) -> None:
    actor, user_id = _resolve_actor(args)
    with db.session() as s:
        r = qa_reject(s, args.report, actor=actor, note=args.note, user_id=user_id)
        _print({"report": r.id, "status": r.status, "rejection_note": r.rejection_note})


def cmd_sign(args) -> None:
    actor, user_id = _resolve_actor(args)
    with db.session() as s:
        r = sign_report(s, args.report, actor=actor, user_id=user_id, role="lead")
        _print({"report": r.id, "status": r.status, "signature": r.signature, "algorithm": r.algorithm})


def cmd_verify_report(args) -> None:
    with db.session() as s:
        _print(verify_report(s, args.report))


def cmd_verify_audit(args) -> None:
    from attestra.persistence.mongo.client import init_mongo

    init_mongo()
    ok, bad = audit.verify(None)
    print("Audit chain intact." if ok else f"Audit chain BROKEN at event {bad}.")
    sys.exit(0 if ok else 1)


def _mongo_migrate_archived(args) -> None:
    print(
        "error: SQL->Mongo assess/plan/import is archived under "
        ".migration_backups/sql_removal/attestra/migration/ "
        "(runtime is Mongo-only; use validate/status for the live DB)",
        file=sys.stderr,
    )
    sys.exit(2)


def cmd_mongo_migrate_validate(args) -> None:
    import json

    from attestra.migration.engine import validate

    report = validate(mongo_uri=args.mongo_uri, mongo_db=args.mongo_db)
    print(json.dumps(report, indent=2, default=str))
    sys.exit(0 if report.get("ok") else 1)


def cmd_mongo_migrate_status(args) -> None:
    import json

    from attestra.migration.engine import status

    print(json.dumps(status(args.run_id, mongo_uri=args.mongo_uri, mongo_db=args.mongo_db), indent=2, default=str))





def cmd_expire_risk(args) -> None:
    db.init(use_migrations=True)
    with db.session() as s:
        n = services.expire_risk_acceptances(s)
    print(f"expired {n} risk acceptance(s)")


def cmd_accept_risk(args) -> None:
    """P0-3: create a risk-acceptance record and move the finding to risk_accepted."""
    from datetime import date as date_cls

    from attestra.models import Finding

    actor, user_id = _resolve_actor(args)
    expires_on = date_cls.fromisoformat(args.expires_on)
    with db.session() as s:
        row = services.accept_risk(
            s,
            args.finding,
            expires_on=expires_on,
            rationale=args.rationale,
            actor=actor,
            owner_user_id=user_id,
        )
        f = s.get(Finding, args.finding)
        print(
            f"risk acceptance #{row.id}: F-{row.finding_id} -> "
            f"{f.status if f else 'risk_accepted'} (expires {row.expires_on})"
        )


def cmd_library_import(args) -> None:
    from attestra.compliance.libraries import import_oscal_catalog, import_scf_csv, install_pack, write_pack

    data = Path(args.file).read_bytes()
    omap = Path(args.map) if args.map else None
    if args.format == "oscal":
        lib = import_oscal_catalog(data, framework=args.framework, name=args.name or None, objective_map=omap)
    else:
        lib = import_scf_csv(data, framework=args.framework or "scf", name=args.name or None, objective_map=omap)
    out = {**lib.summary()}
    if args.install:
        out["installed"] = str(install_pack(lib))
    elif args.output:
        out["written"] = str(write_pack(lib, Path(args.output)))
    _print(out)


def cmd_compliance_export(args) -> None:
    text = services.export_compliance_library_csv()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(text)


def cmd_soc2_sample(args) -> None:
    from attestra.reports import soc2_sampling

    with db.session() as s:
        result = soc2_sampling.build_sample(
            s, args.engagement, args.population,
            period_start=date.fromisoformat(args.period_start) if args.period_start else None,
            period_end=date.fromisoformat(args.period_end) if args.period_end else None,
            seed=args.seed, size=args.size,
        )
    text = soc2_sampling.to_csv(result) if args.format == "csv" else json.dumps(result, indent=2, default=str) + "\n"
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.output}")
    else:
        sys.stdout.write(text)


def cmd_demo(args) -> None:
    """Load a synthetic engagement from tests/fixtures so the dashboard has data."""
    from attestra.auth.keys import create_api_key, create_user

    db.init(use_migrations=True)
    today = date.today()
    lead, tester, qa, assessor = "priya.lead", "arjun.tester", "meera.qa", "rahul.qsa"
    with db.session() as s:
        for username, role, password in (
            (lead, "lead", "demo-lead-pass"),
            (tester, "tester", "demo-tester-pass"),
            (qa, "reviewer", "demo-qa-pass"),
            (assessor, "auditor", "demo-auditor-pass"),
        ):
            try:
                create_user(s, username=username, role=role, password=password, display_name=username)
            except ValueError:
                pass
        e = services.create_engagement(
            s, tenant="Example Retail Pvt Ltd", name="FY27 Q3 VA + PT: e-commerce platform", type="vapt",
            frameworks=["pci_dss_4", "iso_27001_2022", "soc2"],
            window_start=today - timedelta(days=7), window_end=today + timedelta(days=7), actor=lead,
        )
        services.add_authorization(
            s, e.id, filename="authorization.txt", data=(FIXTURES / "authorization.txt").read_bytes(),
            signer="CISO, Example Retail", signed_on=today - timedelta(days=10), expires_on=today + timedelta(days=30),
            rules_of_engagement="Business hours only; no denial-of-service; production non-intrusive only.",
            environments=["production", "staging"], actor=lead,
        )
        for kind, ident, name, env, crit, exp, cde in [
            ("web_app", "https://shop.example.com", "Storefront", "production", 5, "internet", True),
            ("web_app", "https://legacy.example.com", "Legacy storefront", "staging", 2, "internet", False),
            ("image", "registry.example.com/shop/api", "Shop API image", "production", 4, "internal", True),
            ("repo", "services/payments", "Payments service", "production", 5, "internal", True),
            ("repo", "web/src", "Web frontend", "production", 3, "internal", False),
        ]:
            services.add_asset(
                s, e.id, kind=kind, identifier=ident, name=name, environment=env, criticality=crit,
                exposure=exp, in_cde=cde, intrusive_allowed=(env != "production"), actor=lead,
            )
        for tool, fname in [("zap", "zap.json"), ("nuclei", "nuclei.jsonl"), ("trivy", "trivy.json"), ("sarif", "semgrep.sarif")]:
            services.import_results(s, e.id, tool=tool, filename=fname, data=(FIXTURES / fname).read_bytes(), actor=tester)
        services.enrich(s, kev_json=(FIXTURES / "kev.json").read_bytes(), epss_csv=(FIXTURES / "epss.csv").read_bytes(), actor=lead)

        findings = services.list_findings(s, e.id)
        for f in findings[:4]:
            services.transition(s, f.id, to="triaged", actor=tester)
            services.transition(s, f.id, to="validated", actor=tester, note="Confirmed manually per WSTG.")
        services.add_evidence(
            s, findings[0].id, kind="note", filename="validation-notes.txt",
            data=b"Synthetic demo evidence: request/response pair captured during validation.", note="Demo", actor=tester,
        )
        lowest = findings[-1]
        services.transition(s, lowest.id, to="triaged", actor=tester)
        services.transition(s, lowest.id, to="validated", actor=tester)
        services.transition(s, lowest.id, to="fixed", actor=lead, note="Patched in release 1.4.3")
        services.transition(s, lowest.id, to="retest_passed", actor=qa, note="Retest clean")

        services.get_or_create_tenant(
            s, "Example Retail Pvt Ltd", lead, industry="Retail / e-commerce",
            contact_name="Anita Rao, CISO", contact_email="security@example.com",
        )
        services.confirm_control(
            s, e.id, framework="pci_dss_4", ref="11.4.1", status="met", assessor=assessor,
            rationale="Methodology follows OWASP WSTG and covers application and network layers; reviewed.",
            role="auditor",
        )
        from sqlalchemy import select

        from attestra.models import User

        lead_user = s.scalar(select(User).where(User.username == lead))
        qa_user = s.scalar(select(User).where(User.username == qa))
        tech = generate_report(s, e.id, kind="technical", actor=tester, user_id=None)
        approve_report(s, tech.id, actor=qa, user_id=qa_user.id if qa_user else None)
        generate_report(s, e.id, kind="executive", actor=tester)
        for fw in ("pci_dss_4", "iso_27001_2022", "soc2"):
            generate_report(s, e.id, kind="compliance", framework=fw, actor=tester)
        if lead_user:
            _, raw = create_api_key(s, lead_user)
            print(f"Demo lead API key (store now): {raw}")
        print(f"Demo engagement #{e.id} loaded with {len(findings)} findings. Sign in as {lead} / demo-lead-pass")
        print("Run `attestra serve` and open http://127.0.0.1:8000")


def cmd_serve(args) -> None:
    from attestra import config

    config.validate_runtime_config()
    import uvicorn

    uvicorn.run("attestra.api:app", host=args.host, port=args.port, reload=False, **serve_proxy_options())


def serve_proxy_options() -> dict:
    """SEC-005: trust X-Forwarded-For/-Proto only from configured proxies (e.g. the ALB subnets).

    ``ATTESTRA_FORWARDED_ALLOW_IPS`` is a comma list of IPs/CIDRs (uvicorn ``forwarded_allow_ips``);
    unset -> uvicorn default (127.0.0.1 only), so a client cannot spoof its address.
    """
    allow = os.environ.get("ATTESTRA_FORWARDED_ALLOW_IPS", "").strip()
    opts: dict = {"proxy_headers": True, "timeout_graceful_shutdown": 25}
    if allow:
        opts["forwarded_allow_ips"] = allow
    return opts


def cmd_worker(args) -> None:
    """Claim and run scan jobs until interrupted (or run a Temporal worker, Phase 6.2)."""
    from attestra import config, observability
    from attestra.orchestration import orchestrator

    # Scanner stdout/stderr tees (zap-output style) use attestra.scanner INFO; without
    # this they never reach ``docker compose logs -f worker``.
    observability.configure_logging()
    config.validate_runtime_config()
    if orchestrator() == "temporal":
        import asyncio
        import signal

        from attestra.orchestration.temporal_worker import run_worker

        def _term(_signum, _frame):  # DOCKER-007: let asyncio unwind like Ctrl+C
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, _term)
        db.init(use_migrations=True)
        try:
            asyncio.run(run_worker(poll=max(args.poll, 5.0)))
        except KeyboardInterrupt:
            print("worker stopping")
        return
    from attestra.jobs.durable import new_worker_id
    from attestra.jobs.instance_lock import InstanceLock
    from attestra.jobs.pool import WorkerPool, resolve_concurrency

    db.init(use_migrations=True)
    lock = InstanceLock("worker")
    if not lock.acquire(timeout=10):
        print("another worker holds the instance lock", file=sys.stderr)
        sys.exit(1)
    worker_id = new_worker_id()
    concurrency = resolve_concurrency(getattr(args, "concurrency", None))
    # Stop Worker (web page) writes this file; clear a leftover one from an earlier run.
    stop_file = config.DATA_DIR / ".worker-stop"
    try:
        stop_file.unlink(missing_ok=True)
    except OSError:
        pass
    # Remove auth secret files that an earlier (crashed / force-stopped) worker left behind.
    try:
        from attestra.jobs.durable import sweep_auth_secrets

        with db.session() as s:
            removed = sweep_auth_secrets(s)
        if removed:
            print(f"removed {len(removed)} leftover authentication secret file(s)/folder(s): {', '.join(removed)}")
    except Exception as exc:  # noqa: BLE001 - never block the worker on housekeeping
        print(f"warning: could not sweep leftover authentication secrets ({type(exc).__name__})", file=sys.stderr)
    # I-03: maintenance tasks are registered at import; the pool tick is a no-op unless
    # ATTESTRA_MAINTENANCE_ENABLED=1 (and each task's own flag) is on.
    try:
        from attestra.jobs import maintenance

        maintenance.register_builtin_tasks()
    except Exception as exc:  # noqa: BLE001 - never block the worker on maintenance setup
        print(f"warning: maintenance tasks not registered ({type(exc).__name__})", file=sys.stderr)
    # Optional classic auto-screenshots: register Playwright capture_fn when enabled.
    try:
        from attestra.proof.playwright_capture import try_register_auto_screenshot

        if try_register_auto_screenshot():
            print("auto-screenshot: Playwright capture_fn registered")
        elif config.AUTO_SCREENSHOT_ENABLED:
            print(
                "warning: ATTESTRA_AUTO_SCREENSHOT is on but Playwright is unavailable; "
                "findings will not get automatic screenshots",
                file=sys.stderr,
            )
    except Exception as exc:  # noqa: BLE001 - never block the worker on screenshot setup
        print(f"warning: auto-screenshot not registered ({type(exc).__name__})", file=sys.stderr)
    print(f"worker {worker_id} started (runs up to {concurrency} scan(s) at the same time)")
    try:
        pool = WorkerPool(
            worker_id=worker_id,
            concurrency=concurrency,
            poll=args.poll,
            lock_file=lock.path,
            stop_file=stop_file,
        )
        pool.install_signal_handlers()
        pool.run_forever()
    except KeyboardInterrupt:
        print("worker stopping")
    finally:
        lock.release()
    print("worker stopped")


def cmd_healthcheck(args) -> None:
    """DOCKER-009: role-aware container health check (exit 0 healthy, 1 unhealthy).

    Worker containers (heartbeat file present) are healthy while the job loop keeps touching it;
    API containers must answer ``/api/health`` on the local port.
    """
    import time
    import urllib.request

    from attestra.jobs.pool import heartbeat_path

    role = args.role
    hb = heartbeat_path()
    if role == "auto":
        role = "worker" if hb.exists() else "api"
    if role == "worker":
        try:
            age = time.time() - hb.stat().st_mtime
        except OSError:
            print("worker heartbeat missing", file=sys.stderr)
            sys.exit(1)
        if age > args.max_age:
            print(f"worker heartbeat stale ({age:.0f}s)", file=sys.stderr)
            sys.exit(1)
        return
    port = args.port or int(os.environ.get("ATTESTRA_PORT", "8000"))
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/health", timeout=4) as resp:  # noqa: S310 - fixed local URL
            if resp.status != 200:
                sys.exit(1)
            raw = resp.read()
    except Exception as exc:  # noqa: BLE001 - any failure means unhealthy
        print(f"api health check failed ({type(exc).__name__})", file=sys.stderr)
        sys.exit(1)
    # The API answers 200 with status=degraded when MongoDB (Atlas) is unreachable; the container
    # must not report healthy in that case (workers depend on api: service_healthy).
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        body = {}
    mongo = body.get("mongo") if isinstance(body, dict) else None
    if isinstance(mongo, dict) and mongo.get("ok") is False:
        print(f"api health check failed (mongo unavailable: {mongo.get('error', 'unknown')})", file=sys.stderr)
        sys.exit(1)


def cmd_signing_generate(args) -> None:
    from attestra.reports import signing

    pem, pub = signing.generate_private_key_pem()
    print("# Store this PEM as ATTESTRA_REPORT_SIGNING_KEY in your secret manager. It is not saved anywhere.",
          file=sys.stderr)
    print(f"# Public key (base64 raw Ed25519): {pub}", file=sys.stderr)
    print(pem, end="")


def cmd_signing_show_public(args) -> None:
    from attestra.reports import signing

    print(f"source={signing.key_source()} public_key={signing.public_key_b64() or ''}")


def cmd_signing_export(args) -> None:
    from attestra.reports import signing

    print("# Existing file key. Store it as ATTESTRA_REPORT_SIGNING_KEY so already-signed reports keep "
          "verifying, then remove the file.", file=sys.stderr)
    print(signing.export_file_key_pem(), end="")


def cmd_billing_reconcile(args) -> None:
    import json as _json

    from attestra import config
    from attestra.subscriptions import reconcile

    config.validate_runtime_config()
    print(_json.dumps(reconcile.run(actor="cli"), default=str, indent=2))


def cmd_billing_notify(args) -> None:
    from attestra.subscriptions import notifications

    print(notifications.deliver_pending())


def cmd_billing_status(args) -> None:
    from attestra.subscriptions.routes import admin_subscription_rows

    for r in admin_subscription_rows():
        if args.review_only and not r["review_required"]:
            continue
        flag = " [REVIEW]" if r["review_required"] else ""
        print(f"{r['tenant_id']:>5}  {r['account_type']:<8} {r['status']:<20} {r['plan']:<22} {r['name']}{flag}")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="attestra", description="Attestra: from findings to signed attestation.")
    p.add_argument("--actor", default="cli", help="legacy actor name when no --api-key / --user (offline only)")
    p.add_argument("--api-key", default=None, help="API key (or set ATTESTRA_API_KEY)")
    p.add_argument("--user", default=None, help="local username for offline CLI attribution")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create the database").set_defaults(fn=cmd_init)
    sub.add_parser("demo", help="load a synthetic demo engagement").set_defaults(fn=cmd_demo)

    sp = sub.add_parser("user", help="user management")
    user_sub = sp.add_subparsers(dest="user_cmd", required=True)
    spu = user_sub.add_parser("add", help="create a user")
    spu.add_argument("username")
    spu.add_argument("--role", default="tester", choices=["admin", "lead", "tester", "reviewer", "client_viewer", "auditor"])
    spu.add_argument("--password", required=True)
    spu.add_argument("--display-name", default="")
    spu.add_argument("--tenant-id", type=int, default=None)
    spu.set_defaults(fn=cmd_user_add)
    spu = user_sub.add_parser("set-password", help="set a user's password (asks for it if --password is not given)")
    spu.add_argument("username")
    spu.add_argument("--password", default=None, help="new password; leave out to type it at a hidden prompt")
    spu.set_defaults(fn=cmd_user_set_password)
    spu = user_sub.add_parser("disable", help="disable a user (admin any; lead: own-tenant tester/reviewer/client_viewer)")
    spu.add_argument("username")
    spu.set_defaults(fn=cmd_user_disable)

    sp = sub.add_parser("key", help="API key management")
    key_sub = sp.add_subparsers(dest="key_cmd", required=True)
    spk = key_sub.add_parser("create", help="create an API key for a user")
    spk.add_argument("username")
    spk.set_defaults(fn=cmd_key_create)
    spk = key_sub.add_parser("list", help="list API keys (id, user, prefix, status)")
    spk.add_argument("--username", default=None, help="limit to one username")
    spk.set_defaults(fn=cmd_key_list)
    spk = key_sub.add_parser("revoke", help="revoke an API key by id (writes an audit row)")
    spk.add_argument("key_id", type=int)
    spk.set_defaults(fn=cmd_key_revoke)

    sub.add_parser("migrate-storage", help="move legacy files under tenants/<id>/").set_defaults(fn=cmd_migrate_storage)

    from attestra.importers import PARSERS

    sp = sub.add_parser("import", help="import a scanner result file")
    sp.add_argument("engagement", type=int)
    sp.add_argument("tool", choices=sorted(PARSERS))
    sp.add_argument("file")
    sp.set_defaults(fn=cmd_import)

    from attestra.runner.scanners.registry import list_adapters

    sp = sub.add_parser("scan", help="queue a security testing scan (same path as the UI)")
    sp.add_argument("engagement", type=int)
    sp.add_argument("asset", type=int, help="target asset id")
    sp.add_argument("--tool", required=True, choices=list_adapters())
    sp.add_argument("--profile", default="baseline", choices=["baseline", "active", "intrusive"])
    sp.set_defaults(fn=cmd_scan)

    sp = sub.add_parser("enrich", help="apply CISA KEV JSON and/or FIRST EPSS CSV feeds")
    sp.add_argument("--kev")
    sp.add_argument("--epss")
    sp.add_argument("--refresh", action="store_true", help="download KEV/EPSS into DATA_DIR/feeds then apply")
    sp.set_defaults(fn=cmd_enrich)

    # WP3 G-03/G-04: validated threat-intel feeds (last good copy kept on a bad download).
    sp = sub.add_parser("intel", help="threat-intel feeds (KEV/EPSS)")
    isub = sp.add_subparsers(dest="intel_cmd", required=True)
    ip = isub.add_parser("refresh", help="download + validate KEV/EPSS (keeps last good copy)")
    ip.set_defaults(fn=cmd_intel_refresh)
    ip = isub.add_parser("status", help="feed freshness, source version, last errors")
    ip.set_defaults(fn=cmd_intel_status)

    sp = sub.add_parser("purge", help="purge artifacts past retention (default dry-run)")
    sp.add_argument("--execute", action="store_true", help="actually delete (omit for dry-run)")
    sp.set_defaults(fn=cmd_purge)

    sp = sub.add_parser(
        "cert-expiry-check",
        help="daily job: webhook when saved cert end dates cross 30/14/7 days (no network)",
    )
    sp.add_argument("--today", default=None, help="YYYY-MM-DD freeze clock for tests")
    sp.set_defaults(fn=cmd_cert_expiry_check)

    sp = sub.add_parser(
        "checklist-sync",
        help="apply automatic WSTG/ASVS checklist statuses from completed scans/imports and automated runs",
    )
    sp.add_argument("--engagement", type=int, required=True)
    sp.add_argument("--dry-run", action="store_true", help="show changes without saving")
    sp.set_defaults(fn=cmd_checklist_sync)

    sp = sub.add_parser(
        "sla-alert-check",
        help="daily job: email once per open finding past its SLA due date",
    )
    sp.add_argument("--today", default=None, help="YYYY-MM-DD freeze clock for tests")
    sp.set_defaults(fn=cmd_sla_alert_check)

    sp = sub.add_parser("backup", help="backup DB + evidence/reports with sha256 manifest")
    sp.add_argument("dest", help="destination directory")
    sp.set_defaults(fn=cmd_backup)

    sp = sub.add_parser("restore", help="restore from backup dir (refuses on manifest mismatch)")
    sp.add_argument("source", help="backup directory containing manifest.json")
    sp.set_defaults(fn=cmd_restore)

    sp = sub.add_parser("findings", help="list findings by risk")
    sp.add_argument("engagement", type=int)
    sp.add_argument("--status")
    sp.set_defaults(fn=cmd_findings)

    sp = sub.add_parser("transition", help="move a finding through its lifecycle")
    sp.add_argument("finding", type=int)
    sp.add_argument("to")
    sp.add_argument("--note", default="")
    sp.set_defaults(fn=cmd_transition)

    sp = sub.add_parser("compliance", help="show control status for a framework")
    sp.add_argument("engagement", type=int)
    from attestra.compliance import load_library

    sp.add_argument("framework", choices=sorted(load_library().frameworks))
    sp.set_defaults(fn=cmd_compliance)

    sp = sub.add_parser("report", help="generate a draft report")
    sp.add_argument("engagement", type=int)
    sp.add_argument(
        "kind",
        choices=[
            "technical",
            "executive",
            "compliance",
            "iso_soa",
            "ageing",
            "closure_letter",
            "attestation_letter",
            "owasp_top10",
            "high_level",
        ],
    )
    sp.add_argument("--framework")
    sp.set_defaults(fn=cmd_report)

    sub.add_parser("expire-risk", help="reopen findings with expired risk acceptances").set_defaults(fn=cmd_expire_risk)

    sp = sub.add_parser(
        "accept-risk",
        help="accept residual risk on a finding (creates record: rationale + expiry + approver)",
    )
    sp.add_argument("finding", type=int)
    sp.add_argument("--expires-on", required=True, help="YYYY-MM-DD expiry date")
    sp.add_argument("--rationale", required=True, help="reason for accepting residual risk")
    sp.set_defaults(fn=cmd_accept_risk)

    sp = sub.add_parser("compliance-export", help="export control library CSV for external review")
    sp.add_argument("-o", "--output", default="")
    sp.set_defaults(fn=cmd_compliance_export)

    sp = sub.add_parser("library-import", help="import an external control library (OSCAL catalog JSON or SCF CSV)")
    sp.add_argument("format", choices=["oscal", "scf"])
    sp.add_argument("file")
    sp.add_argument("--framework", default="", help="framework key for the pack, e.g. nist_800_53")
    sp.add_argument("--name", default="")
    sp.add_argument("--map", default="", help="objective map YAML {objective: [control ids]}")
    sp.add_argument("-o", "--output", default="", help="write the pack YAML here")
    sp.add_argument("--install", action="store_true", help="add the pack to compliance/data/packs")
    sp.set_defaults(fn=cmd_library_import)

    sp = sub.add_parser("soc2-sample", help="SOC 2 Type II population + seeded sample export")
    sp.add_argument("engagement", type=int)
    sp.add_argument("--population", default="findings", choices=["findings", "remediations"])
    sp.add_argument("--period-start", default="")
    sp.add_argument("--period-end", default="")
    sp.add_argument("--seed", type=int, default=None)
    sp.add_argument("--size", type=int, default=None)
    sp.add_argument("--format", default="csv", choices=["csv", "json"])
    sp.add_argument("-o", "--output", default="")
    sp.set_defaults(fn=cmd_soc2_sample)

    sp = sub.add_parser("submit", help="submit a draft report for QA")
    sp.add_argument("report", type=int)
    sp.set_defaults(fn=cmd_submit)

    sp = sub.add_parser("qa-approve", help="QA-approve a submitted report")
    sp.add_argument("report", type=int)
    sp.set_defaults(fn=cmd_qa_approve)

    sp = sub.add_parser("qa-reject", help="reject a submitted report back to draft")
    sp.add_argument("report", type=int)
    sp.add_argument("--note", required=True)
    sp.set_defaults(fn=cmd_qa_reject)

    sp = sub.add_parser("sign", help="sign a QA-approved report (lead)")
    sp.add_argument("report", type=int)
    sp.set_defaults(fn=cmd_sign)

    sp = sub.add_parser("approve", help="legacy: approve and sign a report (four-eyes)")
    sp.add_argument("report", type=int)
    sp.set_defaults(fn=cmd_approve)

    sp = sub.add_parser("verify-report", help="check a report's hash and signature")
    sp.add_argument("report", type=int)
    sp.set_defaults(fn=cmd_verify_report)

    sub.add_parser("verify-audit", help="verify the audit log hash chain").set_defaults(fn=cmd_verify_audit)

    sp = sub.add_parser("mongo-migrate", help="Mongo migration helpers (validate/status; SQL import archived)")
    mig = sp.add_subparsers(dest="mongo_migrate_cmd", required=True)
    for name, help_text in (
        ("assess", "archived: SQL source assess"),
        ("plan", "archived: SQL source plan"),
        ("import", "archived: SQL->Mongo import"),
    ):
        archived = mig.add_parser(name, help=help_text)
        archived.set_defaults(fn=_mongo_migrate_archived)
    spv = mig.add_parser("validate", help="verify Mongo audit hash chain")
    spv.add_argument("--mongo-uri", default=None)
    spv.add_argument("--mongo-db", default=None)
    spv.set_defaults(fn=cmd_mongo_migrate_validate)
    sps = mig.add_parser("status", help="show checkpoint status for a migration run")
    sps.add_argument("--run-id", required=True)
    sps.add_argument("--mongo-uri", default=None)
    sps.add_argument("--mongo-db", default=None)
    sps.set_defaults(fn=cmd_mongo_migrate_status)

    sp = sub.add_parser("signing-key", help="report signing key provisioning (Ed25519)")
    ssub = sp.add_subparsers(dest="signing_cmd", required=True)
    ssub.add_parser("generate", help="print a new Ed25519 private key (PEM) to store in your secret manager"
                    ).set_defaults(fn=cmd_signing_generate)
    ssub.add_parser("show-public", help="print the public key currently used to sign reports"
                    ).set_defaults(fn=cmd_signing_show_public)
    ssub.add_parser("export-file-key", help="print the existing DATA_DIR key so it can move into a secret unchanged"
                    ).set_defaults(fn=cmd_signing_export)

    sp = sub.add_parser("billing", help="subscription billing operations (reconcile, notifications, status)")
    bsub = sp.add_subparsers(dest="billing_cmd", required=True)
    bsub.add_parser("reconcile", help="retry failed webhooks, sync provider state, expire grants, send emails"
                    ).set_defaults(fn=cmd_billing_reconcile)
    bsub.add_parser("notify", help="deliver queued subscription emails").set_defaults(fn=cmd_billing_notify)
    bst = bsub.add_parser("status", help="show organization subscription classification and access")
    bst.add_argument("--review-only", action="store_true", help="only organizations needing classification review")
    bst.set_defaults(fn=cmd_billing_status)

    sp = sub.add_parser("serve", help="run the API and dashboard")
    sp.add_argument("--host", default="127.0.0.1")
    sp.add_argument("--port", type=int, default=8000)
    sp.set_defaults(fn=cmd_serve)

    sp = sub.add_parser("healthcheck", help="container health check (API: /api/health; worker: heartbeat age)")
    sp.add_argument("--role", choices=("auto", "api", "worker"), default="auto")
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--max-age", type=float, default=180.0, help="worker: max heartbeat age in seconds")
    sp.set_defaults(fn=cmd_healthcheck)

    sp = sub.add_parser("worker", help="run the durable scan job worker")
    sp.add_argument("--poll", type=float, default=2.0, help="seconds between idle polls")
    sp.add_argument(
        "--concurrency",
        type=int,
        default=None,
        help="scans to run at the same time (default: ATTESTRA_WORKER_CONCURRENCY or 2, max 8)",
    )
    sp.set_defaults(fn=cmd_worker)

    args = p.parse_args(argv)
    try:
        args.fn(args)
    except (services.ServiceError, LookupError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
