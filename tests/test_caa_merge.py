"""R15: webcheck dns-caa and testssl DNS_CAArecord merge to one finding."""
from __future__ import annotations

import json

from sqlalchemy import select

from attestra.fingerprint import (
    CAA_VARIANT,
    caa_legacy_fingerprints,
    canonicalize_for_merge,
    fingerprint,
)


def _webcheck_caa(host: str = "shop.example.com") -> bytes:
    return json.dumps(
        {
            "findings": [
                {
                    "id": "dns-caa",
                    "title": "DNS: no CAA record",
                    "severity": "low",
                    "cwe": 16,
                    "location": host,
                    "description": f"No CAA record was found on {host}.",
                    "recommendation": "Publish CAA so only approved CAs may issue certificates.",
                }
            ],
            "checks": [],
        }
    ).encode()


def _testssl_caa(host: str = "shop.example.com", *, with_cwe: bool = True) -> bytes:
    row = {
        "id": "DNS_CAArecord",
        "ip": f"{host}/203.0.113.10",
        "port": "443",
        "severity": "WARN",
        "finding": "No CAA record found",
    }
    if with_cwe:
        row["cwe"] = "CWE-16"
    return json.dumps([row]).encode()


# @lat: [[tests#test_caa_merge.py#Canonical CAA fingerprints match]]
def test_canonical_caa_fingerprints_match():
    """webcheck dns-caa and testssl DNS_CAArecord share the merge fingerprint."""
    wc = canonicalize_for_merge(
        location="shop.example.com",
        cwe=16,
        cves=[],
        title="DNS: no CAA record",
        param="",
        asset_id=1,
        variant="dns-caa",
    )
    ts = canonicalize_for_merge(
        location="shop.example.com:443",
        cwe=326,
        cves=[],
        title="TLS: DNS_CAArecord - No CAA record found",
        param="DNS_CAArecord",
        asset_id=1,
        variant="DNS_CAArecord",
    )
    assert wc["variant"] == CAA_VARIANT
    assert ts["variant"] == CAA_VARIANT
    assert fingerprint(**wc) == fingerprint(**ts)


# @lat: [[tests#test_caa_merge.py#Import both tools one finding]]
def test_import_webcheck_and_testssl_caa_one_finding(engagement):
    """Importing both CAA reports yields one finding with both tools as sources."""
    from attestra import db, services
    from attestra.models import Finding

    with db.session() as s:
        services.import_results(
            s, engagement, tool="webcheck", filename="webcheck-caa.json",
            data=_webcheck_caa(), actor="tester",
        )
        services.import_results(
            s, engagement, tool="testssl", filename="testssl-caa.json",
            data=_testssl_caa(), actor="tester",
        )
        rows = list(s.scalars(select(Finding).where(Finding.engagement_id == engagement)))
        caa = [
            f
            for f in rows
            if "caa" in (f.title or "").lower() or CAA_VARIANT in (f.rule_ids or [])
        ]
        if not caa:
            caa = [
                f
                for f in rows
                if "webcheck" in (f.tools or []) and "testssl" in (f.tools or [])
            ]
        assert len(caa) == 1
        f = caa[0]
        assert sorted(f.tools) == ["testssl", "webcheck"]
        assert any("dns-caa" in r for r in (f.rule_ids or []))
        assert any("DNS_CAArecord" in r for r in (f.rule_ids or []))


# @lat: [[tests#test_caa_merge.py#Legacy testssl CAA still merges]]
def test_legacy_testssl_caa_fingerprint_still_merges(engagement):
    """Older testssl DNS_CAArecord fingerprints upgrade into the shared CAA key."""
    from attestra import db, services
    from attestra.models import Finding

    with db.session() as s:
        eng = services.get_engagement(s, engagement)
        asset = next(a for a in eng.assets if "shop.example.com" in a.identifier)
        old_fp = fingerprint(
            location="shop.example.com:443",
            cwe=16,
            cves=[],
            title="TLS: DNS_CAArecord - No CAA record found",
            param="DNS_CAArecord",
            asset_id=asset.id,
            variant="DNS_CAArecord",
        )
        assert old_fp in caa_legacy_fingerprints(host="shop.example.com", asset_id=asset.id)
        s.add(
            Finding(
                engagement_id=engagement,
                asset_id=asset.id,
                fingerprint=old_fp,
                title="TLS: DNS_CAArecord - No CAA record found",
                description="No CAA record found",
                recommendation="Review CAA DNS records.",
                tools=["testssl"],
                rule_ids=["DNS_CAArecord"],
                cwe=16,
                location="shop.example.com:443 [param: DNS_CAArecord]",
                severity="low",
            )
        )
        s.flush()
        services.import_results(
            s, engagement, tool="webcheck", filename="webcheck-caa.json",
            data=_webcheck_caa(), actor="tester",
        )
        rows = list(s.scalars(select(Finding).where(Finding.engagement_id == engagement)))
        caa = [f for f in rows if "testssl" in (f.tools or [])]
        assert len(caa) == 1
        f = caa[0]
        assert "webcheck" in f.tools
        assert f.fingerprint != old_fp
        assert f.fingerprint == fingerprint(
            **canonicalize_for_merge(
                location="shop.example.com",
                cwe=16,
                cves=[],
                title="DNS: no CAA record",
                param="",
                asset_id=asset.id,
                variant="dns-caa",
            )
        )
