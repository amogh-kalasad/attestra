"""Session handling - MongoDB only.

``session()`` yields a :class:`MongoSession` (SQLAlchemy-Session look-alike that
persists straight to MongoDB). The declarative ``Base`` stays as the schema that
MongoSession maps; there is no SQL engine.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


_engine = None  # kept for callers that probe it (api.py observability)
_SessionLocal = None

_UNSET = object()
current_tenant_ids: ContextVar[frozenset[int] | None] = ContextVar("attestra_tenant_ids", default=None)
# Innermost open MongoSession, so direct read helpers can autoflush pending writes first.
active_session: ContextVar[object | None] = ContextVar("attestra_active_session", default=None)


def autoflush_active() -> None:
    """Flush the innermost open session (SQLAlchemy autoflush semantics for direct Mongo reads).

    Reads that bypass the session (``read_models.view_all`` and friends) would otherwise miss
    changes made earlier in the same unit of work, e.g. a finding just marked with a ticket.
    """
    s = active_session.get()
    if s is not None:
        s.flush()


@contextmanager
def tenant_scope(tenant_ids: Iterable[int] | None) -> Iterator[None]:
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE, is_system_scope

    # Preserve SYSTEM_SCOPE (empty frozenset subclass); do not collapse it to a plain empty set.
    if is_system_scope(tenant_ids):
        resolved: frozenset[int] | None = SYSTEM_SCOPE
    elif tenant_ids is None:
        resolved = None
    else:
        resolved = frozenset(int(t) for t in tenant_ids)
    token = current_tenant_ids.set(resolved)
    try:
        yield
    finally:
        current_tenant_ids.reset(token)


def init(url: str | None = None, *, use_migrations: bool = False) -> None:
    """Initialise MongoDB (client + schema migrations). ``url``/``use_migrations`` are ignored."""
    from attestra.persistence.mongo.adapters import _db

    _db()


def upgrade(url: str | None = None) -> None:
    init()


@contextmanager
def session(tenant_ids: Iterable[int] | None | object = _UNSET):
    from attestra.persistence.mongo.orm_session import MongoSession
    from attestra.persistence.mongo.tenant import SYSTEM_SCOPE, is_system_scope

    if tenant_ids is _UNSET:
        ids = current_tenant_ids.get()
    elif is_system_scope(tenant_ids):
        ids = SYSTEM_SCOPE
    elif tenant_ids is None:
        ids = None
    else:
        ids = frozenset(int(t) for t in tenant_ids)
    s = MongoSession(ids)
    token = active_session.set(s)
    try:
        yield s
        s.commit()
    except Exception:
        s.rollback()
        raise
    finally:
        active_session.reset(token)
