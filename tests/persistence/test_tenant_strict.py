"""K-01: tenant scope fails closed under ATTESTRA_TENANT_STRICT; SYSTEM_SCOPE is explicit.

No MongoDB needed: repositories run against an in-memory fake collection.
"""
# @lat: [[attack-surface-and-platform#Tenant strict mode]]

from __future__ import annotations

import copy
import pickle

import pytest

from attestra.persistence.mongo import tenant as T
from attestra.persistence.mongo.repositories.base import BaseRepository
from tests.discovery._fakedb import FakeDB


class WidgetRepo(BaseRepository):
    collection_name = "widgets"


@pytest.fixture
def strict(monkeypatch):
    monkeypatch.setattr(T, "strict_enabled", lambda: True)


@pytest.fixture
def lax(monkeypatch):
    monkeypatch.setattr(T, "strict_enabled", lambda: False)


@pytest.fixture
def db():
    d = FakeDB()
    d["widgets"].insert_one({"_id": 1, "tenant_id": 10, "name": "a"})
    d["widgets"].insert_one({"_id": 2, "tenant_id": 20, "name": "b"})
    d["engagements"].insert_one({"_id": 100, "tenant_id": 10})
    d["engagements"].insert_one({"_id": 200, "tenant_id": 20})
    return d


def test_strict_flag_off_by_default(monkeypatch):
    from attestra import config

    monkeypatch.delenv("ATTESTRA_TENANT_STRICT", raising=False)
    monkeypatch.setattr(config, "TENANT_STRICT", None, raising=False)
    assert T.strict_enabled() is False
    monkeypatch.setenv("ATTESTRA_TENANT_STRICT", "1")
    assert T.strict_enabled() is True
    # Once INT wires config.TENANT_STRICT it wins over the env var.
    monkeypatch.setattr(config, "TENANT_STRICT", False, raising=False)
    assert T.strict_enabled() is False


def test_legacy_none_is_unrestricted_when_not_strict(lax):
    assert T.effective_scope(None) is None
    assert T.tenant_filter("tenant_id", None) == {}
    T.require_tenant_access(99, None)  # no raise


def test_strict_none_denies_at_effective_scope(strict, caplog):
    """Bare None is denied when resolved once (BaseRepository); helpers treat resolved None as allow-all."""
    with caplog.at_level("WARNING", logger="attestra.tenant"):
        assert T.effective_scope(None, where="unit") == frozenset()
    assert "tenant scope missing in unit" in caplog.text
    # Resolved empty frozenset (strict missing) → match nothing / deny.
    assert T.tenant_filter("tenant_id", frozenset()) == {"tenant_id": {"$in": []}}
    with pytest.raises(T.TenantAccessDenied):
        T.require_tenant_access(10, frozenset())
    # Resolved None (SYSTEM_SCOPE collapsed) stays unrestricted — no second warning.
    with caplog.at_level("WARNING", logger="attestra.tenant"):
        assert T.tenant_filter("tenant_id", None) == {}
        T.require_tenant_access(10, None)
    assert "require_tenant_access" not in caplog.text
    assert "tenant_filter" not in caplog.text


def test_system_scope_is_explicit_unrestricted(strict):
    assert T.effective_scope(T.SYSTEM_SCOPE) is None
    assert T.tenant_filter("tenant_id", T.SYSTEM_SCOPE) == {}
    T.require_tenant_access(10, T.SYSTEM_SCOPE)
    assert T.normalize_tenant_ids(T.SYSTEM_SCOPE) is T.SYSTEM_SCOPE


def test_system_scope_fails_closed_if_treated_as_plain_set():
    # Code that does not know the sentinel sees an empty tenant set → no access.
    assert len(T.SYSTEM_SCOPE) == 0
    assert 10 not in T.SYSTEM_SCOPE
    assert copy.copy(T.SYSTEM_SCOPE) is T.SYSTEM_SCOPE
    assert pickle.loads(pickle.dumps(T.SYSTEM_SCOPE)) is T.SYSTEM_SCOPE


def test_explicit_tenant_set_unchanged_by_strict(strict):
    assert T.tenant_filter("tenant_id", frozenset({20, 10})) == {"tenant_id": {"$in": [10, 20]}}
    T.require_tenant_access(10, frozenset({10}))
    with pytest.raises(T.TenantAccessDenied):
        T.require_tenant_access(20, frozenset({10}))


def test_engagement_ids_strict(db, strict):
    # Resolved None / SYSTEM_SCOPE → unrestricted; empty frozenset → no engagements.
    assert T.engagement_ids_for_tenants(db, None) is None
    assert T.engagement_ids_for_tenants(db, frozenset()) == []
    assert T.engagement_ids_for_tenants(db, T.SYSTEM_SCOPE) is None
    assert T.engagement_ids_for_tenants(db, frozenset({10})) == [100]
    assert T.via_engagement_filter(db, frozenset()) == {"engagement_id": {"$in": []}}
    assert T.via_engagement_filter(db, None) == {}


def test_repository_unscoped_read_raises_under_strict(db, strict):
    repo = WidgetRepo(db, tenant_ids=None)
    assert repo.tenant_ids == frozenset()
    assert repo.requested_tenant_ids is None
    with pytest.raises(T.TenantAccessDenied):
        repo.get_raw(1)


def test_repository_unscoped_write_raises_under_strict(db, strict):
    repo = WidgetRepo(db, tenant_ids=None)
    with pytest.raises(T.TenantAccessDenied):
        repo.insert_with_id({"tenant_id": 10, "name": "new"}, doc_id=3)
    assert repo.replace(1, {"tenant_id": 10, "name": "x"}) is None
    assert repo.delete(1) is False
    assert db["widgets"].find_one({"_id": 1})["name"] == "a"


def test_repository_system_scope_passes_under_strict(db, strict):
    repo = WidgetRepo(db, tenant_ids=T.SYSTEM_SCOPE)
    assert repo.tenant_ids is None  # SYSTEM_SCOPE collapses to unrestricted None once
    assert repo.get_raw(2)["name"] == "b"
    repo.insert_with_id({"tenant_id": 20, "name": "c"}, doc_id=3)
    assert db["widgets"].find_one({"_id": 3})


def test_repository_system_scope_require_tenant_access_no_warn(db, strict, caplog):
    """Admin SYSTEM_SCOPE must not re-warn inside require_tenant_access after collapse."""
    from attestra.persistence.mongo.repositories.core import EngagementRepository

    db["engagements"].insert_one({"_id": 7, "tenant_id": 10, "name": "eng"})
    repo = EngagementRepository(db, tenant_ids=T.SYSTEM_SCOPE)
    with caplog.at_level("WARNING", logger="attestra.tenant"):
        got = repo.get(7)
    assert got is not None and got["id"] == 7
    assert "tenant scope missing" not in caplog.text


def test_repository_cross_tenant_denied_in_both_modes(db, monkeypatch):
    for mode in (True, False):
        monkeypatch.setattr(T, "strict_enabled", lambda m=mode: m)
        repo = WidgetRepo(db, tenant_ids=frozenset({10}))
        assert repo.get_raw(1)["name"] == "a"
        with pytest.raises(T.TenantAccessDenied):
            repo.get_raw(2)
        with pytest.raises(T.TenantAccessDenied):
            repo.insert_with_id({"tenant_id": 20, "name": "evil"}, doc_id=50 + int(mode))


def test_repository_legacy_none_still_unrestricted_when_flag_off(db, lax):
    repo = WidgetRepo(db, tenant_ids=None)
    assert repo.tenant_ids is None
    assert repo.get_raw(2)["name"] == "b"


def test_adapters_credit_repo_scoped_under_strict(strict, monkeypatch):
    """Home/credits helpers must pass an explicit tenant set (K-01 wiring)."""
    from attestra.persistence.mongo import adapters as A

    captured: list = []

    class FakeCreditRepo:
        def __init__(self, db, *, tenant_ids=None):
            captured.append(tenant_ids)

        def ensure_account(self, tenant_id):
            return {"id": tenant_id, "tenant_id": tenant_id, "balance": 3, "grant_total": 3}

        def allocate(self, *a, **k):
            return {"id": 1}

        def consume_for_scan_admit(self, *a, **k):
            return {"id": 1}

        def refund(self, *a, **k):
            return {"id": 1}

    monkeypatch.setattr(A, "_db", lambda: object())
    monkeypatch.setattr(A, "CreditRepository", FakeCreditRepo)
    A.mongo_credit_account(42)
    assert captured[-1] == frozenset({42})


def test_adapters_job_repo_uses_system_scope_under_strict(strict, monkeypatch):
    from attestra.persistence.mongo import adapters as A

    captured: list = []

    class FakeJobRepo:
        def __init__(self, db, *, tenant_ids=None):
            captured.append(tenant_ids)

        def claim(self, *a, **k):
            return None

    monkeypatch.setattr(A, "_db", lambda: object())
    monkeypatch.setattr(A, "JobRepository", FakeJobRepo)
    A.mongo_claim_job("worker-1")
    assert captured[-1] is T.SYSTEM_SCOPE


def test_db_tenant_scope_preserves_system_scope(strict):
    from attestra import db as dbmod

    with dbmod.tenant_scope(T.SYSTEM_SCOPE):
        assert dbmod.current_tenant_ids.get() is T.SYSTEM_SCOPE
    with dbmod.tenant_scope(frozenset({9})):
        assert dbmod.current_tenant_ids.get() == frozenset({9})


def test_data_access_scope_for_maps_admin_to_system_scope(strict, monkeypatch):
    from attestra.auth.keys import Principal
    from attestra.web import data_access

    admin = Principal(user_id=1, username="admin", display_name="A", role="admin", tenant_id=None)
    assert data_access._scope_for(admin) is T.SYSTEM_SCOPE
    assert data_access._scope_for(None) is None

    scoped = Principal(user_id=2, username="t", display_name="T", role="tester", tenant_id=7)
    monkeypatch.setattr("attestra.services.tenant_ids_for", lambda s, p: {7})
    assert data_access._scope_for(scoped) == frozenset({7})


def test_webhook_emit_scopes_repos_to_tenant(strict, monkeypatch):
    """emit must not construct webhook repos with bare None under TENANT_STRICT."""
    from attestra.webhooks import mongo_service as mwh

    captured: list[tuple[str, object]] = []

    class FakeEpRepo:
        def __init__(self, db, *, tenant_ids=None):
            captured.append(("ep", tenant_ids))

        def list(self, **kw):
            return []

        def get(self, *a, **k):
            return None

    class FakeDelRepo:
        def __init__(self, db, *, tenant_ids=None):
            captured.append(("del", tenant_ids))

        def queue(self, *a, **k):
            return {"id": 1}

    class FakeRuleRepo:
        def __init__(self, db, *, tenant_ids=None):
            captured.append(("rule", tenant_ids))

        def list(self, **kw):
            return []

    monkeypatch.setattr(mwh, "WebhookEndpointRepository", FakeEpRepo)
    monkeypatch.setattr(mwh, "WebhookDeliveryRepository", FakeDelRepo)
    monkeypatch.setattr(mwh, "WorkflowRuleRepository", FakeRuleRepo)
    assert mwh.emit(object(), "finding.created", tenant_id=42, data={}) == []
    assert captured
    assert all(scope == frozenset({42}) for _, scope in captured)


def test_webhook_dispatch_due_maps_none_to_system_scope(strict, monkeypatch):
    from attestra.webhooks import mongo_service as mwh

    captured: list = []

    class FakeDelRepo:
        def __init__(self, db, *, tenant_ids=None):
            captured.append(tenant_ids)

        def claim_due(self, **kw):
            return []

    monkeypatch.setattr(mwh, "WebhookDeliveryRepository", FakeDelRepo)
    assert mwh.dispatch_due(object(), tenant_ids=None) == []
    assert captured == [T.SYSTEM_SCOPE]


def test_checkout_session_repo_forces_system_scope(strict):
    from attestra.subscriptions.repository import CheckoutSessionRepository

    repo = CheckoutSessionRepository(FakeDB())
    assert repo.requested_tenant_ids is T.SYSTEM_SCOPE
    assert repo.tenant_ids is None


def test_tenants_for_principal_uses_memberships(strict, monkeypatch):
    from attestra.auth.keys import Principal
    from attestra.web import data_access

    rows = [
        {"_id": 10, "name": "Acme"},
        {"_id": 20, "name": "Beta"},
        {"_id": 30, "name": "Other"},
    ]

    class FakeCur:
        def __init__(self, docs):
            self._docs = list(docs)

        def sort(self, *a, **k):
            return self

        def limit(self, n):
            self._docs = self._docs[: int(n)]
            return self

        def __iter__(self):
            return iter(self._docs)

    class FakeCol:
        def find(self, q):
            if "_id" in q and isinstance(q["_id"], dict) and "$in" in q["_id"]:
                wanted = set(q["_id"]["$in"])
                return FakeCur(r for r in rows if r["_id"] in wanted)
            if "_id" in q:
                return FakeCur(r for r in rows if r["_id"] == q["_id"])
            return FakeCur(rows)

    class FakeDBMap(dict):
        def __getitem__(self, key):
            return FakeCol()

    monkeypatch.setattr(data_access, "_mdb", lambda: FakeDBMap())
    monkeypatch.setattr("attestra.services.tenant_ids_for", lambda s, p: {10, 20})
    principal = Principal(user_id=9, username="m", display_name="M", role="tester", tenant_id=None)
    got = data_access.tenants_for_principal(None, principal)
    assert {t.id for t in got} == {10, 20}
