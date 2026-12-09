"""Frontend dependency discovery and advisory matching (gap-remediation 6.4).

Webcheck already parses ``<script src>`` / ``<link rel=stylesheet href>`` from the
primary page (``webcheck.parse_page_resources``). This module turns those URLs into
an npm component inventory and, only when advisory data is supplied, matches it
with :func:`attestra.intel.osv.correlate`.

Rules this module keeps:

* A library is recorded only when the URL carries a full ``x.y.z`` version in a
  well-known file-name or CDN-path shape. No version, no claim.
* Without advisory data the result is an inventory with status ``not_assessed``,
  never "no vulnerabilities".
* ``vulnerable`` needs an OSV ``high`` match (version listed verbatim);
  ``likely_vulnerable`` is an OSV ``medium`` match (inside an affected range).
  OSV ``low`` matches (version not comparable) stay ``unverified_match`` and do
  not become findings.
* ``outdated`` (newer release known, no advisory matched) is kept apart from
  vulnerable and is reported at ``info``.
* Every row and finding carries provenance: detector, method, source URL and
  advisory source.

Advisory data is an offline JSON file (no network here) named by
``ATTESTRA_FRONTEND_ADVISORY_FILE``: ``{"vulns": [<OSV records>], "latest": {"jquery": "3.7.1"}}``
(``vulns`` alone, or an OSV querybatch ``results`` document, also work).
"""
# @lat: [[perimeter-and-supply-chain#Frontend dependency discovery]]

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from attestra.intel import osv

ADVISORY_FILE_ENV = "ATTESTRA_FRONTEND_ADVISORY_FILE"
DETECTOR = "webcheck frontend asset discovery"

# URL token -> npm package. Only libraries whose file / CDN naming is unambiguous.
KNOWN_LIBRARIES: dict[str, str] = {
    "jquery": "jquery",
    "jquery-ui": "jquery-ui",
    "jquery-migrate": "jquery-migrate",
    "bootstrap": "bootstrap",
    "angular": "angular",
    "react": "react",
    "react-dom": "react-dom",
    "vue": "vue",
    "lodash": "lodash",
    "underscore": "underscore",
    "moment": "moment",
    "handlebars": "handlebars",
    "dompurify": "dompurify",
    "purify": "dompurify",
    "axios": "axios",
    "chart": "chart.js",
    "chart.js": "chart.js",
    "swagger-ui": "swagger-ui-dist",
    "swagger-ui-bundle": "swagger-ui-dist",
    "swagger-ui-dist": "swagger-ui-dist",
    "swagger-ui-standalone-preset": "swagger-ui-dist",
}

_NAMES = "|".join(sorted((re.escape(k) for k in KNOWN_LIBRARIES), key=len, reverse=True))
_VER = r"(?P<ver>\d+\.\d+\.\d+)"
# jquery-3.4.1.min.js, swagger-ui-bundle-5.36.0.js, bootstrap.4.6.2.css
_FILE_RE = re.compile(
    rf"(?:^|/)(?P<name>{_NAMES})[.-]v?{_VER}(?:[.-](?:min|slim|slim\.min|bundle|bundle\.min|esm|umd))*\.(?:js|mjs|css)$",
    re.IGNORECASE,
)
# /npm/jquery@3.4.1/..., unpkg.com/react@18.2.0/..., /ajax/libs/jquery/3.4.1/..., /jquery/3.4.1/
_CDN_AT_RE = re.compile(rf"/(?P<name>{_NAMES})@v?{_VER}(?:/|$)", re.IGNORECASE)
_CDN_DIR_RE = re.compile(rf"/(?P<name>{_NAMES})/v?{_VER}/", re.IGNORECASE)

_SEVERITY_MAP = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}

STATUS_VULNERABLE = "vulnerable"
STATUS_LIKELY = "likely_vulnerable"
STATUS_UNVERIFIED = "unverified_match"
STATUS_OUTDATED = "outdated"
STATUS_CLEAN = "no_known_vulnerability"
STATUS_NOT_ASSESSED = "not_assessed"


@dataclass(frozen=True)
class FrontendComponent:
    """One library seen on a page, with the evidence that named its version."""

    package: str
    version: str
    source_url: str
    method: str  # "file-name" | "cdn-path"
    ecosystem: str = "npm"

    @property
    def purl(self) -> str:
        name = self.package
        if name.startswith("@"):
            name = "%40" + name[1:]
        return f"pkg:npm/{name}@{self.version}"


def component_from_url(url: str) -> FrontendComponent | None:
    """Name + exact version from one asset URL, or None when not reliable."""
    raw = (url or "").strip()
    if not raw:
        return None
    try:
        path = unquote(urlsplit(raw).path or "")
    except ValueError:
        return None
    for rx, method in ((_CDN_AT_RE, "cdn-path"), (_CDN_DIR_RE, "cdn-path"), (_FILE_RE, "file-name")):
        m = rx.search(path)
        if m:
            pkg = KNOWN_LIBRARIES[m.group("name").lower()]
            return FrontendComponent(package=pkg, version=m.group("ver"), source_url=raw[:500], method=method)
    return None


def detect_components(resources: list[dict[str, str]]) -> list[FrontendComponent]:
    """Components from webcheck page resources (scripts and stylesheets only), deduplicated."""
    seen: dict[tuple[str, str], FrontendComponent] = {}
    for res in resources or []:
        if (res.get("kind") or "") not in {"script", "stylesheet"}:
            continue
        comp = component_from_url(res.get("url") or "")
        if comp is not None:
            seen.setdefault((comp.package, comp.version), comp)
    return sorted(seen.values(), key=lambda c: (c.package, c.version))


def load_advisories(path: str | os.PathLike[str] | None = None) -> dict[str, Any] | None:
    """Offline advisory data from ``ATTESTRA_FRONTEND_ADVISORY_FILE`` (None when unset/unreadable)."""
    target = path if path is not None else os.environ.get(ADVISORY_FILE_ENV, "").strip()
    if not target:
        return None
    try:
        raw = Path(target).read_bytes()
        doc = json.loads(raw)
        if isinstance(doc, dict) and not ({"vulns", "results", "id"} & set(doc)):
            vulns: list[dict] = []  # e.g. {"latest": {...}} only
        else:
            vulns = osv.load_vulns(doc)
    except (OSError, ValueError):
        return None
    latest = doc.get("latest") if isinstance(doc, dict) else None
    return {
        "vulns": vulns,
        "latest": {str(k).lower(): str(v) for k, v in (latest or {}).items()} if isinstance(latest, dict) else {},
        "source": f"offline OSV file ({Path(target).name})",
    }


def _vkey(v: str) -> tuple[int, ...] | None:
    parts = re.findall(r"\d+", v or "")
    return tuple(int(p) for p in parts[:3]) if parts else None


def _fixed_versions(vuln: dict, package: str, version: str) -> list[str]:
    out: list[str] = []
    cur = _vkey(version)
    for aff in vuln.get("affected") or []:
        pkg = (aff or {}).get("package") or {}
        if str(pkg.get("name") or "").lower() != package.lower():
            continue
        for rng in aff.get("ranges") or []:
            for ev in (rng or {}).get("events") or []:
                fixed = str((ev or {}).get("fixed") or "")
                fk = _vkey(fixed)
                if fixed and (cur is None or fk is None or fk > cur):
                    out.append(fixed)
    return sorted(set(out), key=lambda v: _vkey(v) or (0,))


def _vuln_severity(vuln: dict) -> str | None:
    for src in (vuln.get("database_specific") or {}, *[(a or {}).get("database_specific") or {} for a in vuln.get("affected") or []]):
        sev = str(src.get("severity") or "").strip().lower()
        if sev in _SEVERITY_MAP:
            return _SEVERITY_MAP[sev]
    return None


def assess(components: list[FrontendComponent], advisories: dict[str, Any] | None) -> list[dict[str, Any]]:
    """One assessment row per component; see module docstring for the statuses."""
    rows: list[dict[str, Any]] = []
    vulns = list((advisories or {}).get("vulns") or [])
    latest = dict((advisories or {}).get("latest") or {})
    source = (advisories or {}).get("source") or ""
    by_id = {str(v.get("id")): v for v in vulns}
    for comp in components:
        row: dict[str, Any] = {
            "package": comp.package,
            "version": comp.version,
            "purl": comp.purl,
            "status": STATUS_NOT_ASSESSED,
            "vulnerabilities": [],
            "upgrade_to": "",
            "provenance": {
                "detector": DETECTOR,
                "method": comp.method,
                "source_url": comp.source_url,
                "advisory_source": source or "none configured",
            },
        }
        if advisories is None:
            rows.append(row)
            continue
        matches = osv.correlate([osv.Component("npm", comp.package, comp.version, comp.purl)], vulns)
        best = max((osv.CONFIDENCE_ORDER[m.confidence] for m in matches), default=0)
        fixed_all: list[str] = []
        for m in matches:
            vuln = by_id.get(m.vuln_id) or {}
            fixed = _fixed_versions(vuln, comp.package, comp.version)
            fixed_all.extend(fixed)
            row["vulnerabilities"].append(
                {
                    "id": m.vuln_id,
                    "cves": m.cves,
                    "aliases": m.aliases,
                    "confidence": m.confidence,
                    "reason": m.reason,
                    "severity": _vuln_severity(vuln),
                    "fixed_in": fixed,
                    "summary": m.summary,
                }
            )
        if fixed_all:
            row["upgrade_to"] = max(fixed_all, key=lambda v: _vkey(v) or (0,))
        newest = latest.get(comp.package.lower(), "")
        if best >= osv.CONFIDENCE_ORDER["high"]:
            row["status"] = STATUS_VULNERABLE
        elif best >= osv.CONFIDENCE_ORDER["medium"]:
            row["status"] = STATUS_LIKELY
        elif best:
            row["status"] = STATUS_UNVERIFIED
        elif newest and (_vkey(newest) or (0,)) > (_vkey(comp.version) or (0,)):
            row["status"] = STATUS_OUTDATED
            row["latest_known"] = newest
        else:
            row["status"] = STATUS_CLEAN
        if newest and "latest_known" not in row:
            row["latest_known"] = newest
        rows.append(row)
    return rows


_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def findings_from_assessment(rows: list[dict[str, Any]], location: str) -> list[dict[str, Any]]:
    """Webcheck-shaped findings: one per vulnerable / outdated component (never per advisory)."""
    out: list[dict[str, Any]] = []
    for row in rows:
        status = row.get("status")
        pkg, ver = row["package"], row["version"]
        prov = row["provenance"]
        prov_text = (
            f"Detected by {prov['detector']} ({prov['method']}) from {prov['source_url']}; "
            f"advisories: {prov['advisory_source']}."
        )
        if status in (STATUS_VULNERABLE, STATUS_LIKELY):
            vulns = [v for v in row["vulnerabilities"] if v["confidence"] in ("high", "medium")]
            ids = ", ".join(v["id"] for v in vulns)
            cves = sorted({c for v in vulns for c in v["cves"]})
            sevs = [v["severity"] for v in vulns if v["severity"]]
            severity = max(sevs, key=lambda s: _SEV_RANK[s]) if sevs else "low"
            sev_note = "" if sevs else " The advisory states no severity; set to low pending review."
            match_note = (
                "version listed verbatim in the advisory"
                if status == STATUS_VULNERABLE
                else "version inside an affected range (generic version ordering; confirm against the advisory)"
            )
            upgrade = row.get("upgrade_to") or ""
            out.append(
                {
                    "id": f"frontend-dep:{pkg}",
                    "title": f"Vulnerable frontend library: {pkg} {ver}"
                    if status == STATUS_VULNERABLE
                    else f"Frontend library {pkg} {ver} likely affected by known advisories",
                    "severity": severity,
                    "cwe": 1395,
                    "description": (
                        f"{pkg} {ver} matches {ids} ({match_note}).{sev_note} {prov_text}"
                    ),
                    "location": location,
                    "recommendation": (
                        f"Upgrade {pkg} to {upgrade} or later." if upgrade
                        else f"No fixed version is listed; review {ids} for mitigations or replace {pkg}."
                    ),
                    "param": pkg,
                    "variant": f"frontend-dep:{pkg}",
                    "package": f"{pkg}@{ver}",
                    "package_version": ver,
                    "fixed_version": upgrade,
                    "confidence": "high" if status == STATUS_VULNERABLE else "medium",
                    "cves": cves,
                }
            )
        elif status == STATUS_OUTDATED:
            out.append(
                {
                    "id": f"frontend-outdated:{pkg}",
                    "title": f"Outdated frontend library: {pkg} {ver}",
                    "severity": "info",
                    "cwe": 1104,
                    "description": (
                        f"{pkg} {ver} is older than the latest known release {row.get('latest_known')}. "
                        f"No advisory matched this version, so this is not a confirmed vulnerability. {prov_text}"
                    ),
                    "location": location,
                    "recommendation": f"Plan an upgrade of {pkg} to {row.get('latest_known')}.",
                    "param": pkg,
                    "variant": f"frontend-outdated:{pkg}",
                    "package": f"{pkg}@{ver}",
                    "package_version": ver,
                }
            )
    return out


def check_frontend_dependencies(
    html: str, location: str, *, advisories: dict[str, Any] | None = None, load_env: bool = True
) -> tuple[list[dict], list[dict]]:
    """Findings and at most one check row for libraries named on the page.

    No library detected -> no row (nothing to say). No advisory data -> one
    ``skipped`` row listing the inventory, so it is never read as "passed".
    """
    from attestra.checks import FAILED, PASSED, SKIPPED, check_row
    from attestra.runner.scanners.webcheck import parse_page_resources

    comps = detect_components(parse_page_resources(html or ""))
    if not comps:
        return [], []
    adv = advisories if advisories is not None else (load_advisories() if load_env else None)
    rows = assess(comps, adv)
    inventory = ", ".join(f"{r['package']}@{r['version']}" for r in rows)
    name = "Frontend libraries with known advisories"
    if adv is None:
        return [], [
            check_row(
                check_id="frontend-deps",
                name=name,
                status=SKIPPED,
                source="webcheck",
                evidence=f"not assessed (no advisory data; set {ADVISORY_FILE_ENV}): {inventory}"[:200],
            )
        ]
    findings = findings_from_assessment(rows, location)
    vulnerable = [f for f in findings if f["id"].startswith("frontend-dep:")]
    status = FAILED if vulnerable else PASSED
    evidence = "; ".join(f"{r['package']}@{r['version']}={r['status']}" for r in rows)
    return findings, [check_row(check_id="frontend-deps", name=name, status=status, source="webcheck", evidence=evidence[:200])]
