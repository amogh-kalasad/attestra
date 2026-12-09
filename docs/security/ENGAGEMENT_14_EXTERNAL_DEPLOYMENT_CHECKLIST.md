# Engagement #14 — External deployment checklist (Final report F)

Operator checklist for **EXTERNAL** infrastructure items from Engagement #14 v7
Final report F and Phase 5 / Sprint 5. This document does **not** change
Cloudflare, load balancers, firewalls, or DNS by itself.

**Do not claim external infrastructure changes completed by changing application
code alone.** In-repo headers, scanners, and docs are product/deploy
confirmation only. Edge, DNS, firewall, and customer-target remediations remain
ops / customer owned until ticked and verified live.

## Ownership matrix

| Area | Attestra app | Attestra deploy / proxy | Customer target (HarmonyPM) | Edge / CDN / DNS / firewall |
|---|---|---|---|---|
| App CSP / Referrer-Policy | Yes (`api_security.py`) | Confirm live responses | N/A for Attestra headers | Must not strip / override insecurely |
| Target / HarmonyPM CSP (F-2 on `/project`, `/sitemap.xml`, `/user/verify`, `/`) | Detect via scanners | N/A | Customer remediates | May enforce at edge |
| security.txt | Serves when contact env set | Set env + proxy `/.well-known/` | Customer may publish own | Proxy / CDN path must reach app |
| TLS / weak ciphers | Detect/report (testssl) | N/A | Customer origin TLS | LB / CDN cipher profile |
| WAF / scanner allowlist | Authorized header only | Optional staging env | Customer WAF rules | Cloudflare / WAF rules |
| CAA / SPF / DANE | Detect/report (webcheck) | N/A | Owner-approved records | DNS host |
| Port exposure | Detect (naabu / posture) | Compose publish guidance | Customer SG / firewall | Network ACL / SG |
| Eng15 retest | Product retest primitives | Staging tenant + env flags | Authorized target fixes | Edge allowlist for scanners |

**Related**

- [`../SECURITY_GAP_REMEDIATION_OPERATIONS.md`](../SECURITY_GAP_REMEDIATION_OPERATIONS.md) §§7–11
- [`lat.md/perimeter-and-supply-chain.md`](../../lat.md/perimeter-and-supply-chain.md)
- [`ENGAGEMENT_14_WAF_ALLOWLIST.md`](ENGAGEMENT_14_WAF_ALLOWLIST.md)
- [`ENGAGEMENT_15_RETEST_RUNBOOK.md`](ENGAGEMENT_15_RETEST_RUNBOOK.md)
- [`ENGAGEMENT_14_V7_GAP_AUDIT.md`](ENGAGEMENT_14_V7_GAP_AUDIT.md) Phase 5
- Compose / env: `ATTESTRA_SECURITY_CONTACT` (see `.env.example`, `compose.yaml`)

Placeholders below use `<ATTESTRA_HOST>`, `<TARGET_HOST>`, `<ISSUER_DOMAIN>` —
never paste production secrets into tickets or this file.

---

## 1. Cloudflare / WAF (edge rules + scanner allowlist)

**Owner:** Edge / CDN / firewall (customer or Attestra ops for Attestra front door).  
**App:** authorized allowlist header only — **no challenge evasion**.

- [ ] Review managed challenge / bot fight impact on authorized Elite scans
- [ ] Prefer IP allowlist **and** pre-shared header match (defense in depth)
- [ ] Configure edge skip rule for the agreed header (see WAF allowlist doc)
- [ ] Configure engagement Extra Headers or staging `ATTESTRA_SCANNER_ALLOWLIST_*`
- [ ] Confirm a single authenticated probe returns application HTML/JSON, not a challenge page
- [ ] Document that Attestra **never** solves, bypasses, or conceals CDN challenges

Verification (illustrative):

```text
curl -sI -H "X-Attestra-Scan: <pre-shared-secret>" https://<TARGET_HOST>/
# Expect application status/headers, not Cloudflare challenge HTML body
```

Full procedure: [`ENGAGEMENT_14_WAF_ALLOWLIST.md`](ENGAGEMENT_14_WAF_ALLOWLIST.md).

---

## 2. Load balancer / TLS terminator cipher profile

**Owner:** Edge / CDN / LB.  
**App:** detection only (testssl importer / grade).

- [ ] Identify the TLS terminator (Cloudflare, ALB/NLB, nginx, etc.)
- [ ] Apply cipher / protocol policy at the terminator (not in application code)
- [ ] Confirm backends are not offering weaker suites on alternate listeners
- [ ] Re-scan with testssl / Attestra after change; compare Eng14 TLS findings

```text
# After ops change only — does not apply the change itself
openssl s_client -connect <ATTESTRA_HOST>:443 -tls1_2 </dev/null 2>/dev/null | findstr /I "Protocol Cipher"
openssl s_client -connect <ATTESTRA_HOST>:443 -tls1_1 </dev/null 2>/dev/null
# Expect TLS 1.1 (and below) to fail handshake when profile is hardened
```

---

## 3. TLS and cipher profile (protocols + suites)

**Owner:** Edge / CDN / LB.  
**Guidance:** TLS 1.2 minimum; TLS 1.3 where compatible; remove 3DES / weak CBC /
SHA-1; prefer PFS (ECDHE). Attestra reports weak suites; it does not reconfigure
the edge.

- [ ] Disable SSLv2/SSLv3, TLS 1.0, TLS 1.1 at terminator
- [ ] Enable TLS 1.2; enable TLS 1.3 where clients allow
- [ ] Remove 3DES, export, NULL, RC4, and weak CBC/SHA-1 suites
- [ ] Prefer ECDHE (or equivalent PFS) suites
- [ ] Verify certificate chain + hostname match on the public name

```text
openssl s_client -connect <ATTESTRA_HOST>:443 -servername <ATTESTRA_HOST> </dev/null
# Optional fuller scan (install testssl.sh separately):
# testssl.sh --protocols --cipher-per-proto --fs <ATTESTRA_HOST>
```

Same checks apply to `<TARGET_HOST>` for HarmonyPM-class Eng14 F-1 / F-6–F-31
findings (customer / their edge).

---

## 4. Firewall / port exposure

**Owner:** Edge / firewall / security groups.  
**Do not change production firewall rules without explicit approval.**

- [ ] Public expect: **80** (redirect to HTTPS) and **443**
- [ ] Review whether **8080** / **8443** (or other alt HTTPS) are internet-facing; close or restrict if unintended
- [ ] Restrict SSH/admin ports to operator IPs
- [ ] Confirm compose / publish ports match intended exposure only
- [ ] Re-run authorized port posture (e.g. naabu) only with signed authorization

```text
# Example probe (authorized targets only)
curl -sI http://<ATTESTRA_HOST>/
curl -sI https://<ATTESTRA_HOST>/
# Do not probe unexpected ports on production without approval
```

---

## 5. DNS CAA

**Owner:** DNS / domain owner.  
**Never invent CAs.** Owner must approve issuers before publishing.

- [ ] Inventory current CAA (or confirm none)
- [ ] Obtain written owner approval for issuer domain(s)
- [ ] Publish `issue` / `issuewild` only for approved CAs; add `iodef` contact if desired
- [ ] Re-check with webcheck / dig after TTL

```text
dig CAA <ATTESTRA_HOST>
# Example shape only — replace with owner-approved issuer, do not invent:
# <ATTESTRA_HOST>.  CAA 0 issue "<ISSUER_DOMAIN>"
```

See also ops §7 in `SECURITY_GAP_REMEDIATION_OPERATIONS.md`.

---

## 6. SPF review

**Owner:** DNS / mail ops.  
**Do not blindly publish `v=spf1 -all` if the domain sends mail.** Inspect first.

- [ ] Determine whether the apex / scanned name sends mail (MX + actual senders)
- [ ] If mail is sent: align SPF with real relays (include/ip4/ip6 as appropriate)
- [ ] If mail is **not** sent and owner confirms: consider restrictive SPF only after review
- [ ] Treat lookup errors as inconclusive (re-run); do not mark “missing” from timeout alone

```text
dig TXT <ATTESTRA_HOST>
dig MX <ATTESTRA_HOST>
```

---

## 7. DANE / TLSA feasibility (optional)

**Owner:** DNS + TLS ops. Optional hardening.

- [ ] Confirm DNSSEC is deployed end-to-end (required for useful DANE)
- [ ] If DNSSEC is absent or incomplete: document “not feasible yet”; skip TLSA
- [ ] If feasible: publish TLSA matching the live cert/SPKI; schedule rotation process
- [ ] Accept webcheck Info guidance when TLSA absent without claiming a High defect

```text
dig DS <ATTESTRA_HOST>
dig TLSA _443._tcp.<ATTESTRA_HOST>
```

---

## 8. security.txt deployment

**Owner:** Attestra deploy / proxy (+ app when env set).  
**In-repo:** `attestra/web/security_txt.py` serves only when contact is configured.

- [ ] Set `ATTESTRA_SECURITY_CONTACT` in the deployment environment (comma-separated `mailto:` / `https:` / `tel:`)
- [ ] Optionally set `ATTESTRA_SECURITY_TXT_EXPIRES`, `ATTESTRA_SECURITY_POLICY_URL`, `ATTESTRA_SECURITY_TXT_LANGUAGES`
- [ ] Proxy `/.well-known/security.txt` from the edge/nginx to the app (or serve equivalent RFC 9116 content at the edge)
- [ ] Confirm 404 is **not** returned solely because contact env is empty in the intended environment
- [ ] curl-verify Contact + future Expires

```text
curl -sS https://<ATTESTRA_HOST>/.well-known/security.txt
# Expect Contact: ... and Expires: <future RFC3339>
# Compose / env keys: ATTESTRA_SECURITY_CONTACT (see compose.yaml / .env.example)
```

Ops detail: `SECURITY_GAP_REMEDIATION_OPERATIONS.md` §§7, 9, 11.

---

## 9. Attestra in-repo headers — confirm deployed responses

**Owner:** Attestra app (implemented) + deploy confirmation.  
**Source:** `attestra/api_security.py` — `APP_CSP` and `Referrer-Policy: no-referrer` via `SecurityHeadersMiddleware`.

- [ ] Deployed build includes current `api_security` middleware
- [ ] Live HTML/API responses include `Content-Security-Policy` matching app policy (`script-src 'self'`; no `unsafe-eval` / unsafe inline scripts on normal app paths)
- [ ] Live responses include `Referrer-Policy: no-referrer`
- [ ] Confirm edge does not strip these headers on Attestra origins
- [ ] Note: sealed report views intentionally use `REPORT_CSP` (style `unsafe-inline`, scripts none)

```text
curl -sI https://<ATTESTRA_HOST>/login
# Expect:
#   content-security-policy: ... script-src 'self' ...
#   referrer-policy: no-referrer
```

In-repo offline proof remains in `tests/test_vapt_headers.py` / `tests/auth/test_api_security.py` — that does **not** replace live deploy confirmation.

---

## 10. Target / HarmonyPM CSP (F-2 class) — customer / edge EXTERNAL

**Owner:** Customer target (HarmonyPM) and/or their edge.  
**Attestra `APP_CSP` is product-only** and does **not** remediate target paths.

Eng14-class surfaces called out for customer CSP work include (examples):
`/project`, `/sitemap.xml`, `/user/verify`, `/`.

- [ ] Customer (or their CDN) sets an appropriate CSP on those responses
- [ ] Attestra scanners detect/report remaining CSP gaps; do not mark FIXED in Attestra product code
- [ ] Keep Attestra vs target findings partitioned in reports (infra vs app headers)

---

## 11. Staging tenant credentials + authorized Eng15 retest

**Owner:** Attestra ops + authorized customer contacts.  
**Pointer:** [`ENGAGEMENT_15_RETEST_RUNBOOK.md`](ENGAGEMENT_15_RETEST_RUNBOOK.md).

- [ ] Staging (or authorized) tenant ready with signed authorization + ownership proof
- [ ] Tenant-A / Tenant-B profiles for T06 when multi-tenant claimed (`ENGAGEMENT_14_T06_TENANT_PROFILES.md`)
- [ ] Disposable SESSLIFE profile / flags as needed (`ATTESTRA_SESSLIFE_ACTIVE`, lifecycle profile id)
- [ ] Consider Eng15 flags: `ATTESTRA_AUTH_MIDSCAN_REQUIRED`, `ATTESTRA_QA_AUTHZ_GAP_BLOCK`, SSRF canary URL
- [ ] WAF allowlist in place for scanner egress (section 1)
- [ ] Execute authorized Eng15 retest per runbook; never auto-close on not_rediscovered alone

---

## Sign-off (ops)

| Gate | Owner | Done |
|---|---|---|
| Edge WAF allowlist (no evasion) | Edge ops | [ ] |
| TLS 1.2+ / weak ciphers removed at terminator | LB / CDN ops | [ ] |
| Firewall ports reviewed with approval | Network ops | [ ] |
| CAA / SPF (owner-approved; SPF not blindly `-all`) | DNS / mail ops | [ ] |
| DANE/TLSA documented or deferred | DNS / TLS ops | [ ] |
| `ATTESTRA_SECURITY_CONTACT` + proxy verified | Attestra deploy | [ ] |
| Live Attestra CSP + Referrer-Policy match in-repo | Attestra deploy | [ ] |
| HarmonyPM / target CSP remediations | Customer | [ ] |
| Staging + authorized Eng15 retest | Attestra + customer | [ ] |

**Reminder:** Completing checkboxes in this Markdown file is documentation only.
EXTERNAL remediations are complete only when the owning system is changed and
live verification passes.
