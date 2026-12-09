"""Gap-remediation Sprint 5 (docx 6.1-6.4): TLS, DNS, headers, frontend supply chain.

Offline only: injected DNS resolvers, inline testssl JSON, a local Starlette app.
No network, no database.
"""
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from attestra.checks import FAILED, PASSED, SKIPPED
from attestra.importers import testssl as testssl_importer
from attestra.importers import webcheck as webcheck_importer
from attestra.runner.scanners import webcheck as wc
from attestra.runner.scanners import webcheck_dns as wdns
from attestra.supply_chain import frontend_deps as fd

ROOT = Path(__file__).resolve().parents[1]
HOST = "www.example.com"
APEX = "example.com"


# --------------------------------------------------------------------------- DNS (6.2)
def _all_records() -> dict:
    return {
        (APEX, "CAA"): ['0 issue "letsencrypt.org"'],
        (HOST, "AAAA"): ["2001:db8::1"],
        (HOST, "MX"): [],
        (HOST, "TXT"): ["v=spf1 -all"],
        (f"_443._tcp.{HOST}", "TLSA"): ["3 1 1 abcd"],
        (APEX, "MX"): [],
        (APEX, "DS"): ["12345 13 2 ABCD"],
        (APEX, "RRSIG"): ["rrsig:DNSKEY"],
    }


def _rows(result) -> dict[str, dict]:
    return {r["id"]: r for r in result.checks}


def test_dns_all_present_passes_without_findings():
    res = wdns.dns_posture(HOST, resolver=_all_records())
    rows = _rows(res)
    for cid in ("dns-caa", "dns-aaaa", "dns-spf", "dns-tlsa", "dns-dnssec"):
        assert rows[cid]["status"] == PASSED, cid
    assert res.findings == []


def test_dns_confirmed_absence_still_fails_and_optional_records_are_info():
    res = wdns.dns_posture(HOST, resolver={})  # every answer empty = NXDOMAIN / NoAnswer
    rows = _rows(res)
    assert rows["dns-caa"]["status"] == FAILED and rows["dns-tlsa"]["status"] == FAILED
    by = {f["id"]: f for f in res.findings}
    assert {"dns-caa", "dns-aaaa", "dns-tlsa", "dns-dnssec-missing"} <= set(by)
    # Optional / hardening records are never presented above info.
    assert by["dns-aaaa"]["severity"] == "info" and by["dns-tlsa"]["severity"] == "info"
    assert "optional" in by["dns-tlsa"]["description"].lower()
    assert not any("inconclusive" in n for n in res.notes)


def test_dns_lookup_error_is_inconclusive_not_missing():
    table = _all_records()

    def resolver(name, rdtype):
        if rdtype in ("CAA", "TLSA"):
            raise TimeoutError("resolver timed out")
        return table.get((name, rdtype), [])

    res = wdns.dns_posture(HOST, resolver=resolver)
    rows = _rows(res)
    for cid in ("dns-caa", "dns-tlsa"):
        assert rows[cid]["status"] == SKIPPED, cid
        assert rows[cid]["evidence"].startswith("inconclusive: DNS lookup error")
    ids = {f["id"] for f in res.findings}
    assert "dns-caa" not in ids and "dns-tlsa" not in ids
    assert rows["dns-aaaa"]["status"] == PASSED  # unaffected checks keep their result
    assert any(n.startswith("inconclusive: DNS lookup error") for n in res.notes)


def test_dns_apex_mx_error_makes_email_rows_inconclusive_not_passed():
    table = _all_records()

    class R:
        def resolve(self, name, rdtype):
            if (name, rdtype) == (APEX, "MX"):
                raise wdns.DnsLookupError("SERVFAIL")
            return table.get((name, rdtype), [])

    res = wdns.dns_posture(HOST, resolver=R())
    rows = _rows(res)
    for cid in ("dns-dmarc", "dns-dkim", "dns-mta-sts", "dns-tls-rpt"):
        assert rows[cid]["status"] == SKIPPED, (cid, rows[cid])
    assert rows["dns-caa"]["status"] == PASSED


def test_dns_lookup_error_never_hides_a_passed_record():
    table = _all_records()
    table[(HOST, "CAA")] = ['0 issue "letsencrypt.org"']

    def resolver(name, rdtype):
        if (name, rdtype) == (APEX, "CAA"):
            raise OSError("network down")
        return table.get((name, rdtype), [])

    rows = _rows(wdns.dns_posture(HOST, resolver=resolver))
    assert rows["dns-caa"]["status"] == PASSED  # found on the host itself: absence never claimed


def test_default_resolver_classifies_dnspython_errors(monkeypatch):
    dns_resolver = pytest.importorskip("dns.resolver")
    import dns.exception

    class FakeResolver:
        def __init__(self, configure=True):
            self.lifetime = 0

        def use_edns(self, *a, **k):
            return None

        def resolve(self, name, rdtype, lifetime=None):
            if rdtype == "CAA":
                raise dns.exception.Timeout()
            if rdtype == "AAAA":
                raise dns_resolver.NoNameservers()
            raise dns_resolver.NXDOMAIN()

    monkeypatch.setattr(dns_resolver, "Resolver", FakeResolver)
    resolve = wdns._default_resolve()
    assert resolve is not None
    assert resolve(HOST, "TXT") == []  # NXDOMAIN = confirmed "no records"
    with pytest.raises(wdns.DnsLookupError):
        resolve(HOST, "CAA")
    with pytest.raises(wdns.DnsLookupError):
        resolve(HOST, "AAAA")
    assert resolve(APEX, "RRSIG") == []  # DNSKEY/SOA/A answered NXDOMAIN: confirmed, not an error


def test_rrsig_all_errors_raise_but_nxdomain_does_not(monkeypatch):
    dns_resolver = pytest.importorskip("dns.resolver")
    import dns.exception

    class Timeouts:
        def resolve(self, *a, **k):
            raise dns.exception.Timeout()

    class Nx:
        def resolve(self, *a, **k):
            raise dns_resolver.NXDOMAIN()

    with pytest.raises(wdns.DnsLookupError):
        wdns._resolve_rrsig_evidence(Timeouts(), APEX)
    assert wdns._resolve_rrsig_evidence(Nx(), APEX) == []


# --------------------------------------------------------------------------- headers (6.3)
GOOD = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "camera=(), microphone=()",
    "content-security-policy": "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
}


def _ids(findings):
    return [f["id"] for f in findings]


def test_permissions_policy_missing_and_present():
    h = dict(GOOD)
    h.pop("permissions-policy")
    f = wc.check_permissions_policy(h, "https://x/")
    assert f and f["id"] == "permissions-policy" and f["severity"] == "low"
    assert wc.check_permissions_policy({**h, "feature-policy": "camera 'none'"}, "u")["description"].find("Feature-Policy") > 0
    assert wc.check_permissions_policy(GOOD, "u") is None


def test_hsts_zero_is_missing_short_is_weak_and_never_both():
    zero = {**GOOD, "strict-transport-security": "max-age=0"}
    findings, _n, checks = wc.evaluate_primary(zero, "https://x/", "x", scheme="https")
    assert "hsts-present" in _ids(findings) and "hsts-weak" not in _ids(findings)
    short = {**GOOD, "strict-transport-security": "max-age=86400"}
    findings, _n, checks = wc.evaluate_primary(short, "https://x/", "x", scheme="https")
    assert "hsts-weak" in _ids(findings) and "hsts-present" not in _ids(findings)
    assert {r["id"]: r["status"] for r in checks}["hsts-weak"] == FAILED
    missing = {k: v for k, v in GOOD.items() if k != "strict-transport-security"}
    findings, _n, _c = wc.evaluate_primary(missing, "https://x/", "x", scheme="https")
    assert _ids(findings).count("hsts-present") == 1 and "hsts-weak" not in _ids(findings)


def test_good_headers_have_no_header_findings():
    findings, _n, checks = wc.evaluate_primary(GOOD, "https://x/", "x", scheme="https")
    bad = {"hsts-present", "hsts-weak", "x-content-type-options", "referrer-policy", "permissions-policy"}
    assert not bad & set(_ids(findings))
    assert not [i for i in _ids(findings) if i.startswith("csp")]
    status = {r["id"]: r["status"] for r in checks}
    assert status["permissions-policy"] == PASSED and status["hsts-weak"] == PASSED


def test_session_cookie_flags_reported_per_flag():
    headers = {"set-cookie": "session=abc; Path=/"}
    findings, checks = wc.check_cookies(headers, "https://x/")
    blob = " ".join(f["title"] for f in findings)
    for flag in ("Secure", "HttpOnly", "SameSite"):
        assert flag in blob
    assert "abc" not in json.dumps(findings) + json.dumps(checks)  # cookie value never echoed
    assert "session=<redacted>; Path=/" in findings[0]["description"]


def test_permissions_policy_dedupes_with_zap_concept():
    rules = __import__("attestra.crossmerge", fromlist=["x"])._merged_compiled_rules()
    concept = rules["header:permissions-policy-missing"]
    assert any(r.search("webcheck/permissions-policy") for r, _t in concept["webcheck"])
    assert any(r.search("10063") for r, _t in concept["zap"])


def test_attestra_own_headers_pass_the_scanner_checks(monkeypatch):
    from starlette.applications import Starlette
    from starlette.responses import HTMLResponse
    from starlette.routing import Route
    from starlette.testclient import TestClient

    from attestra.api_security import SecurityHeadersMiddleware

    monkeypatch.setenv("ATTESTRA_COOKIE_SECURE", "1")  # HSTS is sent only on HTTPS deployments

    async def page(request):
        return HTMLResponse("<p>ok</p>")

    app = Starlette(routes=[Route("/dashboard", page)])
    app.add_middleware(SecurityHeadersMiddleware)
    resp = TestClient(app).get("/dashboard")
    headers = {k.lower(): v for k, v in resp.headers.items()}
    findings, _n, _c = wc.evaluate_primary(headers, "https://attestra.test/dashboard", "attestra.test", scheme="https")
    ids = set(_ids(findings))
    assert not ids & {"hsts-present", "hsts-weak", "x-content-type-options", "referrer-policy", "permissions-policy"}
    assert not [i for i in ids if i.startswith("csp")], ids


# --------------------------------------------------------------------------- security.txt (6.2)
def _resp(body: str, status: int = 200, ctype: str = "text/plain"):
    return SimpleNamespace(status=status, headers={"content-type": ctype}, body=body.encode())


def test_security_txt_validation():
    future = (datetime.now(UTC) + timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    past = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    loc = "https://x/.well-known/security.txt"
    assert wc.check_security_txt(_resp(f"Contact: mailto:a@x.test\nExpires: {future}\n"), loc) is None
    assert "Expires" in wc.check_security_txt(_resp("Contact: mailto:a@x.test\n"), loc)["description"]
    assert "past" in wc.check_security_txt(_resp(f"Contact: mailto:a@x.test\nExpires: {past}\n"), loc)["description"]
    assert "RFC 3339" in wc.check_security_txt(_resp("Contact: mailto:a@x.test\nExpires: soon\n"), loc)["description"]
    assert wc.check_security_txt(_resp("nope", status=404), loc)["id"] == "security-txt"


def test_app_security_txt_route(monkeypatch):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from attestra.web import security_txt as st

    app = FastAPI()
    app.include_router(st.public_router)
    c = TestClient(app)
    monkeypatch.delenv(st.CONTACT_ENV, raising=False)
    assert c.get("/.well-known/security.txt").status_code == 404  # no invented contact

    monkeypatch.setenv(st.CONTACT_ENV, "security@attestra.test, https://attestra.test/report\r\nX: injected, javascript:alert(1)")
    monkeypatch.setenv("ATTESTRA_PUBLIC_URL", "https://attestra.test")
    monkeypatch.delenv(st.EXPIRES_ENV, raising=False)
    r = c.get("/.well-known/security.txt")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/plain")
    body = r.text
    assert "Contact: mailto:security@attestra.test" in body
    assert "javascript" not in body and "X: injected" not in body
    assert "Canonical: https://attestra.test/.well-known/security.txt" in body
    # The app's own file passes the scanner's validation.
    assert wc.check_security_txt(_resp(body), "https://attestra.test/.well-known/security.txt") is None


def test_security_txt_served_by_the_real_app(monkeypatch):
    from fastapi.testclient import TestClient

    try:
        from attestra.api import app
    except Exception as exc:  # pragma: no cover - environment without app deps
        pytest.skip(f"attestra.api import failed: {type(exc).__name__}")
    monkeypatch.setenv("ATTESTRA_SECURITY_CONTACT", "mailto:security@attestra.test")
    r = TestClient(app).get("/.well-known/security.txt")
    assert r.status_code == 200, r.status_code
    assert "Contact: mailto:security@attestra.test" in r.text
    assert r.headers.get("x-content-type-options") == "nosniff"  # app security headers still applied


# --------------------------------------------------------------------------- TLS (6.1)
def _ts(rows):
    return json.dumps(
        [{"ip": "shop.example.com/93.184.216.34", "port": "443", "cwe": "", **r} for r in rows]
    ).encode()


def test_tls_deprecated_protocols_and_modern_support():
    raw = _ts([
        {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
        {"id": "TLS1_1", "severity": "INFO", "finding": "offered (deprecated)"},
        {"id": "TLS1_2", "severity": "MEDIUM", "finding": "not offered"},
        {"id": "TLS1_3", "severity": "INFO", "finding": "not offered and downgraded to a weaker protocol"},
    ])
    out = testssl_importer.parse(raw)
    titles = [f.title for f in out]
    assert "TLS: TLS 1.1 protocol offered" in titles
    assert titles.count("TLS: neither TLS 1.2 nor TLS 1.3 offered") == 1
    assert not [t for t in titles if t.startswith("TLS: TLS1_2 -")]  # no duplicate generic row
    summary = testssl_importer.summarize(raw)
    assert summary["tls12"] == "not offered" and summary["tls13"] == "not offered"
    assert summary["deprecated_protocols_offered"] == ["TLS1", "TLS1_1"]


def test_tls13_only_is_not_flagged_and_unknown_is_not_claimed():
    out = testssl_importer.parse(_ts([
        {"id": "TLS1_2", "severity": "MEDIUM", "finding": "not offered"},
        {"id": "TLS1_3", "severity": "OK", "finding": "offered with final"},
    ]))
    assert out == []
    # Only one of the rows present: never claim "neither offered".
    assert testssl_importer.parse(_ts([{"id": "TLS1_2", "severity": "MEDIUM", "finding": "not offered"}])) == []


def test_tls_forward_secrecy_hostname_chain_cipher_expiry():
    raw = _ts([
        {"id": "FS", "severity": "MEDIUM", "finding": "not offered"},
        {"id": "cert_trust <hostCert#1>", "severity": "HIGH", "finding": "certificate does not match supplied URI"},
        {"id": "cert_chain_of_trust", "severity": "CRITICAL", "finding": "failed (chain incomplete)"},
        {"id": "cipher-tls1_2_xc011", "severity": "HIGH", "finding": "TLSv1.2 xc011 ECDHE-RSA-RC4-SHA ECDH 256 RC4 128"},
        {"id": "cert_notAfter", "severity": "OK", "finding": "2026-01-10 00:00"},
    ])
    out = testssl_importer.parse(raw, today=datetime(2026, 1, 1).date())
    by = {f.title: f for f in out}
    fs = by["TLS: forward secrecy (ECDHE/DHE key exchange) not offered"]
    assert fs.severity == "medium" and fs.variant == "FS" and fs.cwe == 326
    host = by["TLS: certificate does not match the hostname"]
    assert host.severity == "high"
    assert by["TLS: certificate chain of trust failed"].severity == "high"
    assert any(t.startswith("TLS: weak cipher offered") for t in by)
    assert any(f.variant == "cert_expirationStatus" for f in out)  # expiry warning band
    s = testssl_importer.summarize(raw)
    assert s["forward_secrecy"] == "not offered" and s["hostname_match"] == "mismatch"


def test_tls_good_posture_classification():
    raw = _ts([
        {"id": "TLS1", "severity": "OK", "finding": "not offered"},
        {"id": "TLS1_2", "severity": "OK", "finding": "offered"},
        {"id": "TLS1_3", "severity": "OK", "finding": "offered with final"},
        {"id": "FS", "severity": "OK", "finding": "offered"},
        {"id": "cert_trust", "severity": "OK", "finding": "Ok via SAN"},
    ])
    assert testssl_importer.parse(raw) == []
    s = testssl_importer.summarize(raw)
    assert (s["tls12"], s["tls13"], s["forward_secrecy"], s["hostname_match"]) == ("offered", "offered", "offered", "OK")
    assert s["deprecated_protocols_offered"] == []


# --------------------------------------------------------------------------- supply chain (6.4)
JQ_VULN = {
    "id": "GHSA-gxr4-xjj5-5px2", "aliases": ["CVE-2020-11022"], "summary": "XSS in jQuery htmlPrefilter",
    "database_specific": {"severity": "MODERATE"},
    "affected": [{"package": {"ecosystem": "npm", "name": "jquery"}, "versions": ["3.4.1"],
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "3.5.0"}]}]}],
}
LODASH_RANGE = {
    "id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"],
    "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                  "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
}


def test_component_detection_needs_a_full_version():
    c = fd.component_from_url
    assert (c("/static/js/jquery-3.4.1.min.js").package, c("/static/js/jquery-3.4.1.min.js").version) == ("jquery", "3.4.1")
    assert c("https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js").version == "5.3.2"
    assert c("https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.20/lodash.min.js") is None  # lodash.js token not known
    assert c("https://cdnjs.cloudflare.com/ajax/libs/moment/2.29.1/moment.min.js").version == "2.29.1"
    assert c("/static/vendor/swagger-ui-bundle-5.36.0.js").package == "swagger-ui-dist"
    assert c("/static/js/jquery.min.js") is None  # no version, no claim
    assert c("/static/js/jquery-3.4.min.js") is None  # partial version is not reliable
    assert c("/static/app-1.2.3.js") is None  # unknown library


def test_assessment_statuses_and_provenance():
    comps = [fd.FrontendComponent("jquery", "3.4.1", "/j/jquery-3.4.1.js", "file-name"),
             fd.FrontendComponent("lodash", "4.17.20", "/npm/lodash@4.17.20/", "cdn-path"),
             fd.FrontendComponent("moment", "2.29.1", "/m/moment-2.29.1.js", "file-name"),
             fd.FrontendComponent("vue", "3.4.0", "/v/vue-3.4.0.js", "file-name")]
    assert {r["status"] for r in fd.assess(comps, None)} == {fd.STATUS_NOT_ASSESSED}
    adv = {"vulns": [JQ_VULN, LODASH_RANGE], "latest": {"moment": "2.30.1", "vue": "3.4.0"}, "source": "test"}
    rows = {r["package"]: r for r in fd.assess(comps, adv)}
    assert rows["jquery"]["status"] == fd.STATUS_VULNERABLE and rows["jquery"]["upgrade_to"] == "3.5.0"
    assert rows["jquery"]["vulnerabilities"][0]["severity"] == "medium"
    assert rows["lodash"]["status"] == fd.STATUS_LIKELY
    assert rows["moment"]["status"] == fd.STATUS_OUTDATED
    assert rows["vue"]["status"] == fd.STATUS_CLEAN
    assert rows["jquery"]["provenance"]["source_url"] == "/j/jquery-3.4.1.js"
    findings = {f["id"]: f for f in fd.findings_from_assessment(list(rows.values()), "https://x/")}
    jq = findings["frontend-dep:jquery"]
    assert jq["severity"] == "medium" and jq["cves"] == ["CVE-2020-11022"] and jq["package"] == "jquery@3.4.1"
    assert "3.5.0" in jq["recommendation"] and "GHSA-gxr4-xjj5-5px2" in jq["description"]
    assert findings["frontend-dep:lodash"]["severity"] == "low"  # advisory gave no severity
    assert findings["frontend-outdated:moment"]["severity"] == "info"
    assert "not a confirmed vulnerability" in findings["frontend-outdated:moment"]["description"]
    assert "frontend-dep:vue" not in findings and "frontend-dep:moment" not in findings


def test_low_confidence_match_is_not_a_finding():
    weird = {"id": "GHSA-odd", "affected": [{"package": {"ecosystem": "npm", "name": "jquery"},
                                             "ranges": [{"type": "GIT", "events": [{"introduced": "abc"}]}]}]}
    rows = fd.assess([fd.FrontendComponent("jquery", "3.7.1", "/j/jquery-3.7.1.js", "file-name")], {"vulns": [weird]})
    assert rows[0]["status"] == fd.STATUS_UNVERIFIED
    assert fd.findings_from_assessment(rows, "u") == []


def test_webcheck_html_body_and_importer_keep_package_provenance(tmp_path, monkeypatch):
    html = ('<script src="/static/js/jquery-3.4.1.min.js"></script>'
            '<script src="/static/js/jquery-3.4.1.min.js"></script>'
            '<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/css/bootstrap.min.css">')
    monkeypatch.delenv(fd.ADVISORY_FILE_ENV, raising=False)
    findings, checks = wc.check_html_body(html, "https://x/", scheme="https")
    row = {r["id"]: r for r in checks}["frontend-deps"]
    assert row["status"] == SKIPPED and "jquery@3.4.1" in row["evidence"]
    assert not [f for f in findings if f["id"].startswith("frontend")]

    feed = tmp_path / "osv.json"
    feed.write_text(json.dumps({"vulns": [JQ_VULN]}))
    monkeypatch.setenv(fd.ADVISORY_FILE_ENV, str(feed))
    findings, checks = wc.check_html_body(html, "https://x/", scheme="https")
    deps = [f for f in findings if f["id"].startswith("frontend-dep:")]
    assert len(deps) == 1  # same library twice on the page -> one finding
    assert {r["id"]: r for r in checks}["frontend-deps"]["status"] == FAILED
    nf = webcheck_importer.parse(json.dumps({"findings": deps}).encode())[0]
    assert nf.rule_id == "webcheck/frontend-dep:jquery" and nf.package == "jquery@3.4.1"
    assert nf.cves == ["CVE-2020-11022"] and nf.fixed_version == "3.5.0" and nf.confidence == "high"


def test_page_without_libraries_adds_no_dependency_row():
    _f, checks = wc.check_html_body("<p>hi</p>", "https://x/", scheme="https")
    assert "frontend-deps" not in {r["id"] for r in checks}


def test_vendored_assets_match_the_pinned_manifest():
    manifest = json.loads((ROOT / "attestra" / "supply_chain" / "vendored_assets.json").read_text())
    vendor = ROOT / "attestra" / "web" / "static" / "vendor"
    pinned: dict[str, str] = {}
    for comp in manifest["components"]:
        pinned.update(comp["files"])
    on_disk = {p.name for p in vendor.iterdir() if p.is_file()}
    assert on_disk == set(pinned), "vendored files changed without updating vendored_assets.json"
    for name, digest in pinned.items():
        data = (vendor / name).read_bytes()
        if not name.endswith(".png"):
            data = data.replace(b"\r\n", b"\n")
        assert hashlib.sha256(data).hexdigest() == digest, name
    swagger = next(c for c in manifest["components"] if c["package"] == "swagger-ui-dist")
    assert all(swagger["version"] in n for n in swagger["files"] if n.startswith("swagger-ui"))
    # The scanner's own detector reads the same version from the served file name.
    assert fd.component_from_url(f"/static/vendor/swagger-ui-bundle-{swagger['version']}.js").version == swagger["version"]


# --------------------------------------------------------------------------- VAPT leftovers
def test_static_js_leftover_comments_removed():
    js = (ROOT / "attestra" / "web" / "static" / "attestra.js").read_text(encoding="utf-8")
    assert "Nothing active on first poll" not in js
    csrf = (ROOT / "attestra" / "web" / "static" / "csrf.js").read_text(encoding="utf-8")
    assert "/*" not in csrf and "//" not in csrf.replace("://", "")
    assert "X-CSRF-Token" in csrf and "csrf_token" in csrf  # behaviour kept
