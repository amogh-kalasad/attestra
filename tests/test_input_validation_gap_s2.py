"""gap-S2 3.1: schema-style server-side input validation (boundary, malformed, unexpected
types, stored-XSS output encoding, no value reflection in errors)."""
# @lat: [[interfaces#Configuration#Production hardening controls]]

from __future__ import annotations

import inspect
import json

import pytest
from pydantic import BaseModel, Field

from attestra import input_validation as iv
from attestra.services import ServiceError


class _LoginIn(BaseModel):
    email: str = Field(max_length=10)
    password: str = Field(max_length=5)


# ---------------------------------------------------------------- clean_text


def test_boundaries_min_max():
    assert iv.clean_text("a" * 200, field="name", max_len=200) == "a" * 200
    with pytest.raises(iv.InputValidationError):
        iv.clean_text("a" * 201, field="name", max_len=200)
    with pytest.raises(iv.InputValidationError):
        iv.clean_text("ab", field="name", min_len=3)
    assert iv.clean_text("", field="name", min_len=3) == ""  # optional empty is allowed
    with pytest.raises(iv.InputValidationError):
        iv.clean_text("   ", field="name", required=True)


def test_normalises_and_preserves_unicode_and_business_text():
    assert iv.clean_text("  Café ACME & Sons (Pvt) Ltd  ", field="n") == "Café ACME & Sons (Pvt) Ltd"
    assert iv.clean_text("Cafe\u0301", field="n") == "Café"  # NFC
    for legit in ("株式会社テスト", "شركة الاختبار", "O'Brien <QA>", "Zoë Ünal-Søren"):
        assert iv.clean_text(legit, field="n") == legit


@pytest.mark.parametrize("bad", ["a\x00b", "line\nbreak", "tab\there", "x\x1b[31m", "\x7f", "a\u0085b"])
def test_single_line_rejects_control_characters(bad):
    with pytest.raises(iv.InputValidationError):
        iv.clean_text(bad, field="name")


def test_multiline_allows_newlines_and_tabs_but_not_nul():
    assert iv.clean_text("line1\r\nline2\tx", field="notes", multiline=True) == "line1\nline2\tx"
    with pytest.raises(iv.InputValidationError):
        iv.clean_text("ok\x00", field="notes", multiline=True)


def test_bidi_override_rejected_in_single_line_only():
    with pytest.raises(iv.InputValidationError):
        iv.clean_text("invoice\u202egpj.exe", field="name")
    assert "\u202e" in iv.clean_text("note \u202e text", field="notes", multiline=True)


@pytest.mark.parametrize("bad", [{"$ne": ""}, ["a"], 123, b"bytes"])
def test_rejects_non_text_types_including_operator_objects(bad):
    with pytest.raises(iv.InputValidationError):
        iv.clean_text(bad, field="name")


def test_error_message_never_echoes_value():
    secret = "hunter2-SECRET\x00"
    with pytest.raises(iv.InputValidationError) as ei:
        iv.clean_text(secret, field="display name")
    assert "hunter2" not in str(ei.value) and "display name" in str(ei.value)


def test_exc_mapping_to_service_error():
    with pytest.raises(ServiceError):
        iv.clean_text("x" * 300, field="engagement name", max_len=200, exc=ServiceError)


# ---------------------------------------------------------------- email / list


@pytest.mark.parametrize("ok,expected", [
    ("Alice.Smith+qa@Example.COM", "Alice.Smith+qa@example.com"),
    ("o'brien@sub.example.co.in", "o'brien@sub.example.co.in"),
    ("user@bücher.de", "user@bücher.de"),
])
def test_email_valid(ok, expected):
    assert iv.clean_email(ok) == expected


@pytest.mark.parametrize("bad", ["plain", "a@b", "a@@b.com", "a b@c.com", "<x>@evil.com", "a@b.c", "x" * 65 + "@a.com",
                                 "a@" + "b" * 250 + ".com", "a@b.com\nBcc: x@y.com"])
def test_email_invalid(bad):
    with pytest.raises(iv.InputValidationError):
        iv.clean_email(bad)


def test_email_optional_and_required():
    assert iv.clean_email("") == ""
    with pytest.raises(iv.InputValidationError):
        iv.clean_email("", required=True)


def test_list_validation():
    assert iv.clean_list([" web ", "web", "", "api"], field="scope") == ["web", "api"]
    with pytest.raises(iv.InputValidationError):
        iv.clean_list("web,api", field="scope")
    with pytest.raises(iv.InputValidationError):
        iv.clean_list([str(i) for i in range(101)], field="scope")
    with pytest.raises(iv.InputValidationError):
        iv.clean_list([{"$gt": ""}], field="scope")


# ---------------------------------------------------------------- service-layer wiring


def test_create_engagement_rejects_bad_name_before_any_write():
    from attestra import services

    for bad in ("", "x" * 201, "evil\x00name", {"$ne": ""}):
        with pytest.raises(ServiceError):
            services.create_engagement(None, tenant="t", name=bad, type="va", frameworks=[], window_start=None,
                                       window_end=None, actor="test")


def test_tenant_fields_validated_before_any_write():
    from attestra import services

    with pytest.raises(ServiceError):
        services.get_or_create_tenant(None, "Acme", "test", contact_email="not-an-email")
    with pytest.raises(ServiceError):
        services.get_or_create_tenant(None, "Acme", "test", contact_name="a\nb")
    with pytest.raises(ServiceError):
        services.get_or_create_tenant(None, "Acme\u202e", "test")
    with pytest.raises(ServiceError):
        services.get_or_create_tenant(None, "Acme", "test", technical_scope=[{"$ne": 1}])


def test_finding_note_and_control_rationale_validated():
    from attestra import services

    with pytest.raises(ServiceError):
        services.transition(None, 1, to="validated", actor="t", note="x" * 10_001)
    with pytest.raises(ServiceError):
        services.confirm_control(None, 1, framework="pci", ref="1.1", status="met", assessor="a", rationale="r\x00")


def test_asset_update_paths_and_registration_are_wired():
    from attestra import services
    from attestra.users import mongo_service, registration

    assert 'field="target identifier"' in inspect.getsource(services.add_asset)
    assert 'field="notes"' in inspect.getsource(services.add_asset)
    assert "clean_text(name" in inspect.getsource(services.update_engagement)
    assert "clean_text(display_name" in inspect.getsource(registration.register_customer)
    assert "_clean_text(display_name" in inspect.getsource(mongo_service.accept_invite)


# ---------------------------------------------------------------- errors / output encoding


def test_json_422_does_not_reflect_submitted_values():
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from attestra.web import errors

    app = FastAPI()
    errors.install(app)

    @app.post("/api/x")
    def x(body: _LoginIn):
        return {"ok": True}

    r = TestClient(app).post("/api/x", json={"email": "victim@example.com", "password": "S3cretPassw0rd!"},
                             headers={"accept": "application/json"})
    assert r.status_code == 422
    text = r.text
    assert "S3cretPassw0rd" not in text and "victim@example.com" not in text
    detail = r.json()["detail"]
    assert {tuple(d["loc"]) for d in detail} == {("body", "email"), ("body", "password")}
    assert all(set(d) == {"loc", "msg", "type"} for d in detail)
    assert "Traceback" not in text


def test_safe_validation_errors_shape():
    out = iv.safe_validation_errors([{"loc": ("body", "a"), "msg": "bad", "type": "x", "input": "SECRET", "ctx": {"k": 1}}])
    assert out == [{"loc": ["body", "a"], "msg": "bad", "type": "x"}]
    assert "SECRET" not in json.dumps(out)


def test_stored_xss_payload_is_escaped_by_portal_and_report_templates():
    from attestra.reports import render
    from attestra.web import ui

    payload = '<script>alert(1)</script><img src=x onerror=alert(2)>'
    html = ui.templates.env.from_string("<p>{{ v }}</p>").render(v=payload)
    assert "<script>" not in html and "&lt;script&gt;" in html and "<img" not in html
    rep = render._env.from_string("<p>{{ v }}</p>").render(v=payload)
    assert "<script>" not in rep and "&lt;script&gt;" in rep
    # Validation keeps the business text verbatim (no lossy blacklist); encoding happens on output.
    assert iv.clean_text(payload, field="title", max_len=500) == payload
