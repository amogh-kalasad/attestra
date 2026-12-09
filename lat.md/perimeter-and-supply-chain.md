# Perimeter and supply-chain checks

TLS, DNS, HTTP security header and frontend dependency behaviour added by gap-remediation Sprint 5 (docx 6.1 to 6.4), on top of the passive [[runner#Scanner runs#webcheck (passive headers and DNS)]] adapter and the testssl importer.

## DNS lookup errors are inconclusive

A DNS lookup that fails is reported as unknown, never as "record missing".

[[attestra/runner/scanners/webcheck_dns.py#dns_posture]] wraps the resolver in [[attestra/runner/scanners/webcheck_dns.py#_TrackedResolve]]. NXDOMAIN and NoAnswer still mean "no records". Timeouts, SERVFAIL / no reachable nameserver and any exception from an injected resolver raise [[attestra/runner/scanners/webcheck_dns.py#DnsLookupError]]. [[attestra/runner/scanners/webcheck_dns.py#_apply_lookup_errors]] then turns the affected failed rows into `skipped` rows with `inconclusive: DNS lookup error (...)` evidence, drops their findings and adds one note. A failed apex MX lookup also downgrades the DMARC / DKIM / MTA-STS / TLS-RPT "not applicable (no MX)" passes. Optional records (AAAA, TLSA/DANE, SPF on a host without MX) stay `info` hardening advice.

## security.txt validation and serving

Webcheck validates RFC 9116 fields; the app can serve its own file.

[[attestra/runner/scanners/webcheck.py#check_security_txt]] now also requires a valid, future `Expires:` field. When the security.txt request is refused or fails, [[attestra/runner/scanners/webcheck.py#WebcheckAdapter#scan]] records a `skipped` (inconclusive) row instead of a "missing" finding. [[attestra/web/security_txt.py#security_txt]] serves `/.well-known/security.txt` only when `ATTESTRA_SECURITY_CONTACT` is set (404 otherwise, so no contact is invented); `Expires` rolls 180 days ahead unless `ATTESTRA_SECURITY_TXT_EXPIRES` is set.

## Header strength checks

Permissions-Policy presence and HSTS max-age strength, one finding per issue.

[[attestra/runner/scanners/webcheck.py#check_permissions_policy]] (`permissions-policy`, Low) merges with ZAP 10063 through the `header:permissions-policy-missing` concept in [[attestra/crossmerge.py#CONCEPT_RULES]]. [[attestra/runner/scanners/webcheck.py#check_hsts_present]] treats `max-age=0` as no usable HSTS; [[attestra/runner/scanners/webcheck.py#check_hsts_strength]] (`hsts-weak`, Info) runs only when HSTS is present, below [[attestra/runner/scanners/webcheck.py#HSTS_MIN_MAX_AGE]]. Cookie evidence goes through [[attestra/runner/scanners/webcheck.py#redact_set_cookie]] so cookie values never reach findings or check rows.

## TLS posture classification

testssl rows for modern protocols, forward secrecy and hostname validation get explicit results.

[[attestra/importers/testssl.py#parse]] judges `TLS1_2` and `TLS1_3` together per location: one High finding only when both rows are present and both are not offered (TLS 1.3-only passes; a missing row is never read as "not offered"). `FS` not offered becomes a Medium forward-secrecy finding and a `cert_trust` hostname mismatch a High finding; both keep the generic path's cwe / param / variant so fingerprints stay stable. [[attestra/importers/testssl.py#summarize]] adds `tls12`, `tls13`, `deprecated_protocols_offered`, `forward_secrecy` and `hostname_match`.

## Frontend dependency discovery

Libraries named on the primary page are inventoried; vulnerability claims need advisory data and a reliable version match.

[[attestra/supply_chain/frontend_deps.py#component_from_url]] accepts only a full `x.y.z` version from a known file-name or CDN-path shape. [[attestra/supply_chain/frontend_deps.py#assess]] uses [[attestra/intel/osv.py#correlate]]: OSV high confidence is `vulnerable`, medium is `likely_vulnerable`, low stays `unverified_match` (no finding), a newer known release with no advisory is `outdated` (Info). Without `ATTESTRA_FRONTEND_ADVISORY_FILE` the `frontend-deps` check row is `skipped` with the inventory. [[attestra/supply_chain/frontend_deps.py#findings_from_assessment]] emits one finding per component with package, CVEs, fixed version and provenance; [[attestra/importers/webcheck.py#parse]] keeps those fields. The vendored Swagger UI assets are pinned by sha256 in `attestra/supply_chain/vendored_assets.json`.

## Engagement 14 Sprint 5 EXTERNAL checklist

Ops-only Final report F remediations (Cloudflare/WAF, TLS, CAA/SPF/DANE, firewall) live in `docs/security/ENGAGEMENT_14_EXTERNAL_DEPLOYMENT_CHECKLIST.md`; in-repo checks stay in [[tests#Engagement 14 Sprint 5 external checklist]].

## Tests

Offline coverage in `tests/test_gap_s5_perimeter.py` (no network, no database).

Injected DNS resolvers (timeouts, SERVFAIL, confirmed absence), header sets including Attestra's own [[attestra/api_security.py#SecurityHeadersMiddleware]] output, security.txt bodies and the app route, inline testssl JSON for protocols / FS / hostname / chain / cipher / expiry, OSV fixtures for each dependency status, the vendored-asset hash manifest, and the removed static JS comments.
