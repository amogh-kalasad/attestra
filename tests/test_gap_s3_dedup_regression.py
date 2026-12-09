"""Gap remediation Phase 3 (4.3): cross-scanner dedup regression set (pure, no database)."""
from __future__ import annotations

from types import SimpleNamespace

from attestra import crossmerge
from attestra.fingerprint import canonicalize_for_merge, fingerprint

H = "https://shop.example.com"


def F(i, tool, title, *, sev="low", loc=H + "/", rule=(), cwe=None, cves=(), asset=1, status="new", urls=()):
    return SimpleNamespace(
        id=i, tools=[tool], title=title, severity=sev, location=loc, rule_ids=list(rule), cwe=cwe,
        cves=list(cves), asset_id=asset, status=status, affected_urls=list(urls), merge_rationale="",
    )


def obs_row(tool, sev, *, original_id="", evidence=(), rule=()):
    return SimpleNamespace(tool=tool, severity=sev, original_id=original_id, rule_ids=list(rule),
                           evidence_refs=list(evidence), title="", confidence="")


def groups(rows, obs=None):
    return crossmerge.compute_groups(rows, obs or {})


def _linked(rows, obs=None):
    return {frozenset([p.id, *rel]) for p, rel in groups(rows, obs)}


def test_duplicate_csp_alerts_across_scanners_link():
    z = F(1, "zap", "CSP: Wildcard Directive", sev="medium", rule=["10055"], cwe=693)
    w = F(2, "webcheck", "CSP: script-src allows unsafe-inline", rule=["webcheck/csp:script-src-unsafe-inline"], cwe=693)
    assert _linked([z, w]) == {frozenset({1, 2})}


def test_csp_missing_vs_weak_csp_stay_distinct():
    missing = F(1, "zap", "Content Security Policy (CSP) Header Not Set", rule=["10038"], cwe=693)
    weak = F(2, "webcheck", "CSP: script-src allows unsafe-inline", rule=["webcheck/csp:script-src-unsafe-inline"], cwe=693)
    assert _linked([missing, weak]) == set()


def test_duplicate_cookie_security_alerts_link_only_when_unambiguous():
    z = F(1, "zap", "Cookie No HttpOnly Flag", rule=["10010"], cwe=1004)
    w = F(2, "webcheck", "Session cookie 'sid' is missing HttpOnly", rule=["webcheck/cookie:sid:httponly"], cwe=1004)
    assert _linked([z, w]) == {frozenset({1, 2})}
    assert groups([z, w])[0][1][2].startswith("map:cookie:httponly-missing")
    zs = F(3, "zap", "Cookie Without Secure Flag", rule=["10011"], cwe=614)
    ws = F(4, "webcheck", "Session cookie 'sid' is missing Secure", rule=["webcheck/cookie:sid:secure"], cwe=614)
    assert _linked([zs, ws]) == {frozenset({3, 4})}
    # Two webcheck cookies for one ZAP rule: ambiguous, never auto-linked.
    w2 = F(5, "webcheck", "Cookie 'pref' is missing HttpOnly", rule=["webcheck/cookie:pref:httponly"], cwe=1004)
    assert _linked([z, w, w2]) == set()
    # HttpOnly and Secure are different issues even on the same cookie.
    assert _linked([z, ws]) == set()


def test_duplicate_tls_alerts_link():
    t = F(1, "testssl", "TLS 1.0 offered", sev="medium", loc="shop.example.com:443", rule=["TLS1"])
    n = F(2, "nuclei", "Deprecated TLS 1.0", sev="low", loc="shop.example.com:443", rule=["deprecated-tls:tls_1.0"])
    t11 = F(3, "testssl", "TLS 1.1 offered", sev="medium", loc="shop.example.com:443", rule=["TLS1_1"])
    assert _linked([t, n, t11]) == {frozenset({1, 2})}


def test_equivalent_findings_with_different_scanner_names_keep_provenance_and_severity():
    z = F(1, "zap", "Strict-Transport-Security Header Not Set", sev="low", rule=["10035"], cwe=319)
    n = F(2, "nuclei", "HSTS missing", sev="info", rule=["http-missing-security-headers:strict-transport-security"])
    obs = {1: [obs_row("zap", "low", original_id="10035", evidence=["GET / -> no HSTS"])],
           2: [obs_row("nuclei", "info", original_id="http-missing-security-headers:strict-transport-security", evidence=["matcher hit"])]}
    (primary, related), = groups([z, n], obs)
    assert primary.id == 1 and set(related) == {2}  # highest severity is primary; never reduced
    assert (z.severity, n.severity) == ("low", "info")  # source severities untouched
    sources = crossmerge.build_sources([z, n], obs)
    assert {s["tool"] for s in sources} == {"zap", "nuclei"}
    assert any(s["evidence"] == ["GET / -> no HSTS"] for s in sources)  # original evidence preserved
    assert {s["severity"] for s in sources} == {"low", "info"}


def test_same_title_different_vulnerabilities_are_not_merged():
    a = F(1, "zap", "Missing security header", rule=["10020"], cwe=1021)  # anti-clickjacking
    b = F(2, "nuclei", "Missing security header", rule=["http-missing-security-headers:x-content-type-options"])
    assert _linked([a, b]) == set()


def test_same_cwe_different_components_stay_apart_and_same_component_links():
    a = F(1, "zap", "Reflected XSS", sev="high", loc=H + "/search?q=", cwe=79, urls=[H + "/search?q="])
    b = F(2, "nuclei", "XSS in profile", sev="medium", loc=H + "/profile?name=", cwe=79, urls=[H + "/profile?name="])
    assert _linked([a, b]) == set()
    c = F(3, "nuclei", "Reflected XSS (q)", sev="medium", loc=H + "/search?q=", cwe=79, urls=[H + "/search?q="])
    assert _linked([a, c]) == {frozenset({1, 3})}
    # Different hosts never merge, even with the same CVE-less CWE and path.
    d = F(4, "nuclei", "Reflected XSS", loc="https://other.example.com/search?q=", cwe=79, urls=["https://other.example.com/search?q="])
    assert _linked([a, d]) == set()


def test_same_tool_rows_are_never_merged():
    a = F(1, "zap", "X", rule=["10010"], cwe=1004)
    b = F(2, "zap", "X", rule=["10010"], cwe=1004, loc=H + "/a")
    assert _linked([a, b]) == set()


def test_different_urls_same_underlying_issue_share_one_grouped_fingerprint():
    def fp(url, rule="10038", tool="zap"):
        kw = canonicalize_for_merge(location=url, cwe=693, cves=[], title="CSP header not set", tool=tool, rule_key=rule, asset_id=1)
        return fingerprint(**kw)

    assert fp(H + "/a") == fp(H + "/b?x=1") == fp(H + "/")
    assert fp(H + "/a") != fp("https://api.example.com/a")  # different origin = different component
    assert fp(H + "/a", rule="10038") != fp(H + "/a", rule="10020")  # same CWE, different rule
    # Non-grouped tools keep per-URL identity.
    assert fp(H + "/a", tool="nuclei") != fp(H + "/b", tool="nuclei")


def test_repeated_dedup_runs_are_stable():
    rows = [
        F(1, "zap", "Cookie No HttpOnly Flag", rule=["10010"], cwe=1004),
        F(2, "webcheck", "Session cookie 'sid' is missing HttpOnly", rule=["webcheck/cookie:sid:httponly"], cwe=1004),
        F(3, "testssl", "TLS 1.0 offered", loc="shop.example.com:443", rule=["TLS1"]),
        F(4, "nuclei", "Deprecated TLS 1.0", loc="shop.example.com:443", rule=["deprecated-tls:tls_1.0"]),
    ]
    first = [(p.id, dict(r)) for p, r in groups(rows)]
    for _ in range(3):
        assert [(p.id, dict(r)) for p, r in groups(rows)] == first
    assert len(first) == 2


def test_counts_after_consolidation_are_not_inflated():
    rows = [
        F(1, "zap", "Strict-Transport-Security Header Not Set", rule=["10035"], cwe=319),
        F(2, "nuclei", "HSTS missing", rule=["http-missing-security-headers:strict-transport-security"]),
        F(3, "webcheck", "HSTS missing", rule=["webcheck/hsts-present"]),
        F(4, "zap", "Reflected XSS", sev="high", loc=H + "/search?q=", cwe=79, urls=[H + "/search?q="]),
    ]
    related = {rid for _p, rel in groups(rows) for rid in rel}
    visible = [f for f in rows if f.id not in related]
    assert len(visible) == 2  # 3 HSTS rows -> 1 issue, XSS stays separate


def test_false_positive_member_is_not_primary_and_severity_not_reduced():
    z = F(1, "zap", "Strict-Transport-Security Header Not Set", sev="medium", rule=["10035"], status="false_positive")
    n = F(2, "nuclei", "HSTS missing", sev="low", rule=["http-missing-security-headers:strict-transport-security"])
    (primary, _rel), = groups([z, n])
    assert primary.id == 2 and z.severity == "medium"
