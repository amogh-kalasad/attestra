"""Optional SMTP email. Off unless ATTESTRA_SMTP_HOST is set; never logs the password."""
# @lat: [[interfaces#Email alerts]]
# @lat: [[interfaces#Customer self-service registration]]

from __future__ import annotations

import datetime
import html as html_lib
import logging
import os
import smtplib
from collections.abc import Callable
from email.message import EmailMessage
from urllib.parse import urlparse

log = logging.getLogger(__name__)

# Tests replace this with a fake that records messages (no real network).
DeliverFn = Callable[[EmailMessage], None]
_deliver_override: DeliverFn | None = None

# Portal light theme (attestra.css :root) - Deep Navy + Steel Blue + muted cyan.
_NAVY = "#244A73"  # --accent
_STEEL = "#2D6FA8"  # --steel / --accent-line
_BRAND = "#276678"  # --brand (muted cyan, decorative)
_TITLE = "#203247"  # --title / --ink
_INK2 = "#3A4A5C"  # --ink-2
_QUIET = "#526171"  # --quiet
_RULE = "#D7E0E8"  # --rule
_SOFT = "#EAF2F8"  # --accent-soft / --surface-2
_BG = "#F4F6F8"  # --bg
_CARD = "#FFFFFF"  # --card
_TILE = "#EEF2F6"  # --tile


def smtp_configured() -> bool:
    return bool(os.environ.get("ATTESTRA_SMTP_HOST", "").strip())


def set_deliver(fn: DeliverFn | None) -> None:
    """Install or clear a deliver function (tests use an in-memory fake)."""
    global _deliver_override
    _deliver_override = fn


def can_send() -> bool:
    """True when SMTP is configured or a test deliver function is installed."""
    return smtp_configured() or _deliver_override is not None


def public_base_url(*, override: str | None = None) -> str:
    """External origin for email/login links (`ATTESTRA_PUBLIC_URL`, else `ATTESTRA_URL`).

    Trailing slash is stripped. Callers must set a real https origin in staging/production;
    localhost / empty bases produce weak links and raise spam risk.
    """
    raw = (override or os.environ.get("ATTESTRA_PUBLIC_URL") or os.environ.get("ATTESTRA_URL") or "").strip()
    return raw.rstrip("/")


def _is_weak_public_url(base: str) -> bool:
    if not base:
        return True
    try:
        host = (urlparse(base).hostname or "").lower()
    except Exception:
        return True
    return host in ("", "localhost", "127.0.0.1", "0.0.0.0", "::1") or host.endswith(".local")


def _warn_weak_public_url(base: str, *, context: str) -> None:
    app_env = (os.environ.get("APP_ENV") or "").strip().lower()
    if not _is_weak_public_url(base):
        return
    if app_env in ("production", "staging"):
        log.error(
            "%s: ATTESTRA_PUBLIC_URL is missing or points at localhost (%r); "
            "set the external https origin (e.g. https://attestra.example.com) and recreate api",
            context,
            base or "",
        )
    else:
        log.warning(
            "%s: weak ATTESTRA_PUBLIC_URL %r - email sign-in links may be localhost; "
            "set the public https URL in production",
            context,
            base or "",
        )


def _truthy(name: str, default: str = "true") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes")


def _smtp_deliver(msg: EmailMessage) -> None:
    """Connect and send. Reads password from env; never logs it."""
    host = os.environ["ATTESTRA_SMTP_HOST"].strip()
    port = int(os.environ.get("ATTESTRA_SMTP_PORT", "587"))
    user = os.environ.get("ATTESTRA_SMTP_USER", "")
    password = os.environ.get("ATTESTRA_SMTP_PASSWORD", "")
    # Prefer explicit TLS flag; fall back to STARTTLS (invite-era name).
    use_tls = _truthy("ATTESTRA_SMTP_TLS", os.environ.get("ATTESTRA_SMTP_STARTTLS", "true"))
    with smtplib.SMTP(host, port, timeout=15) as smtp:
        if use_tls:
            smtp.starttls()
        if user:
            smtp.login(user, password)
        smtp.send_message(msg)


def send_email(
    to: str | list[str],
    subject: str,
    text: str,
    *,
    html: str = "",
    sender: str | None = None,
) -> bool:
    """Send a plain + optional HTML email. Returns True when handed to SMTP/fake.

    Quietly skips (one info log, no error) when SMTP is not configured.
    """
    recipients = [t.strip() for t in ([to] if isinstance(to, str) else list(to)) if t and t.strip()]
    if not recipients:
        return False
    if not smtp_configured() and _deliver_override is None:
        log.info("email skipped: ATTESTRA_SMTP_HOST not set")
        return False
    from_addr = (
        sender
        or os.environ.get("ATTESTRA_SMTP_FROM", "")
        or os.environ.get("ATTESTRA_SMTP_USER", "")
        or "attestra@localhost"
    )
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    # Transactional mail hints (help filters; never include unsubscribe for account mail).
    msg["X-Auto-Response-Suppress"] = "OOF, AutoReply"
    msg["Auto-Submitted"] = "auto-generated"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    deliver = _deliver_override or _smtp_deliver
    deliver(msg)
    log.info("email handed to SMTP subject=%r to_count=%s", subject, len(recipients))
    return True


def _auth_link_html(
    *,
    header_title: str,
    header_subtitle: str,
    who: str,
    lead: str,
    body: str,
    detail_rows: list[tuple[str, str]],
    cta_label: str,
    link: str,
    expiry_line: str,
    security_notice: str,
    current_year: int | None = None,
) -> str:
    """Compact portal-light auth email (invite / reset) sharing welcome tokens."""
    who_e = _escape(who)
    lead_e = _escape(lead)
    body_e = _escape(body)
    link_e = _escape(link)
    cta_e = _escape(cta_label)
    header_e = _escape(header_title)
    sub_e = _escape(header_subtitle)
    expiry_e = _escape(expiry_line)
    notice_e = _escape(security_notice)
    year = int(current_year or datetime.date.today().year)
    preheader = _escape(f"{header_title}. {expiry_line}")
    rows = [(label, value) for label, value in detail_rows if value]
    detail_html = ""
    for i, (label, value) in enumerate(rows):
        margin = "0" if i == len(rows) - 1 else "0 0 8px"
        mono = (
            "font-family:Consolas,'Courier New',monospace;"
            if label.lower() in ("username", "link")
            else ""
        )
        detail_html += (
            f'<p style="margin:{margin};font-size:13px;color:{_QUIET};">'
            f'<strong style="color:{_TITLE};">{_escape(label)}:</strong> '
            f'<span style="{mono}color:{_TITLE};">{_escape(value)}</span></p>'
        )
    details_block = ""
    if detail_html:
        details_block = f"""
              <p style="margin:0 0 12px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{_TITLE};">Account</p>
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin:0 0 16px;background:{_SOFT};border:1px solid {_RULE};border-radius:8px;">
                <tr>
                  <td style="padding:12px 14px;">
                    {detail_html}
                  </td>
                </tr>
              </table>"""

    return f"""<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="x-apple-disable-message-reformatting">
<title>{header_e}</title>
<!--[if mso]>
<style type="text/css">
  table, td {{ font-family: Arial, Helvetica, sans-serif !important; }}
</style>
<![endif]-->
<style type="text/css">
  @media only screen and (max-width:620px) {{
    .em-card {{ width:100% !important; }}
    .em-pad {{ padding-left:12px !important; padding-right:12px !important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;width:100%;background:{_BG};font-family:Arial,Helvetica,sans-serif;color:{_TITLE};">
  <div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">{preheader}&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;</div>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;background:{_BG};margin:0;padding:0;">
    <tr>
      <td align="center" style="padding:0;margin:0;">
        <!--[if mso]>
        <table role="presentation" width="720" cellspacing="0" cellpadding="0" border="0"><tr><td>
        <![endif]-->
        <table role="presentation" class="em-card" width="100%" cellspacing="0" cellpadding="0" border="0"
               style="width:100%;max-width:720px;background:{_CARD};border:1px solid {_RULE};overflow:hidden;">
          <tr>
            <td class="em-pad" style="background:{_NAVY};padding:24px 16px 22px;">
              <p style="margin:0;font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#C9D6E4;font-family:Arial,Helvetica,sans-serif;">Security testing &amp; attestation platform</p>
              <p style="margin:10px 0 0;font-size:13px;letter-spacing:0.14em;text-transform:uppercase;color:#FFFFFF;font-family:Arial,Helvetica,sans-serif;font-weight:700;">{header_e}</p>
              <p style="margin:12px 0 0;font-size:22px;font-weight:700;color:#FFFFFF;font-family:Arial,Helvetica,sans-serif;line-height:1.25;">{sub_e}</p>
            </td>
          </tr>
          <tr>
            <td class="em-pad" style="padding:22px 16px 8px;font-family:Arial,Helvetica,sans-serif;">
              <p style="margin:0 0 10px;font-size:16px;color:{_TITLE};">Hello {who_e},</p>
              <p style="margin:0 0 12px;font-size:16px;font-weight:700;color:{_TITLE};line-height:1.35;">{lead_e}</p>
              <p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:{_QUIET};">{body_e}</p>
              {details_block}
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin:0 0 14px;">
                <tr>
                  <td align="center" bgcolor="{_NAVY}" style="background:{_NAVY};border-radius:8px;">
                    <!--[if mso]>
                    <v:roundrect xmlns:v="urn:schemas-microsoft-com:vml" href="{link_e}" style="height:50px;v-text-anchor:middle;width:680px;" arcsize="12%" stroke="f" fillcolor="{_NAVY}">
                      <w:anchorlock/>
                      <center style="color:#ffffff;font-family:Arial,sans-serif;font-size:15px;font-weight:bold;">{cta_e}</center>
                    </v:roundrect>
                    <![endif]-->
                    <!--[if !mso]><!-- -->
                    <a href="{link_e}" style="display:block;width:100%;box-sizing:border-box;padding:15px 12px;font-size:15px;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:#FFFFFF;text-decoration:none;text-align:center;border-radius:8px;font-family:Arial,Helvetica,sans-serif;line-height:1.2;">
                      {cta_e}
                    </a>
                    <!--<![endif]-->
                  </td>
                </tr>
              </table>
              <p style="margin:0 0 8px;font-size:12px;line-height:1.5;color:{_QUIET};">If the button does not work, copy and paste this link:</p>
              <p style="margin:0 0 16px;font-size:12px;line-height:1.5;word-break:break-all;">
                <a href="{link_e}" style="color:{_NAVY};text-decoration:underline;">{link_e}</a>
              </p>
              <p style="margin:0 0 8px;font-size:13px;line-height:1.5;color:{_TITLE};font-weight:600;">{expiry_e}</p>
            </td>
          </tr>
          <tr>
            <td class="em-pad" style="padding:16px;border-top:1px solid {_RULE};background:{_TILE};font-family:Arial,Helvetica,sans-serif;">
              <p style="margin:0;font-size:15px;font-weight:700;color:{_TITLE};">Attestra</p>
              <p style="margin:4px 0 0;font-size:13px;font-style:italic;color:{_QUIET};">From findings to signed attestation.</p>
              <p style="margin:8px 0 0;font-size:12px;color:{_QUIET};">Security testing &amp; attestation platform</p>
              <p style="margin:4px 0 0;font-size:12px;color:{_QUIET};">A product by <strong style="color:{_TITLE};">AntHive Tech</strong></p>
              <p style="margin:12px 0 0;font-size:12px;color:{_QUIET};">&copy; {year} AntHive Tech. All rights reserved.</p>
              <p style="margin:14px 0 0;font-size:12px;line-height:1.5;color:{_QUIET};">
                <strong style="color:{_TITLE};">Security notice:</strong> {notice_e}
              </p>
            </td>
          </tr>
        </table>
        <!--[if mso]></td></tr></table><![endif]-->
      </td>
    </tr>
  </table>
</body>
</html>
"""


def send_link(
    to: str,
    link: str,
    *,
    purpose: str = "invite",
    username: str = "",
    display_name: str = "",
    organization_name: str = "",
    ttl_hours: int | None = None,
) -> bool:
    """Send the invite/reset link if SMTP is configured. Returns True when sent.

    HTML uses the same portal light shell as welcome (navy header, one CTA, security footer).
    """
    if not to:
        return False
    base = public_base_url()
    _warn_weak_public_url(base, context=f"{purpose} email")
    who = (display_name or username or "there").strip() or "there"
    hours = int(ttl_hours) if ttl_hours is not None else (24 if purpose == "reset" else 72)
    expiry_line = f"This link expires in {hours} hour{'s' if hours != 1 else ''} and can be used only once."
    details: list[tuple[str, str]] = []
    if organization_name:
        details.append(("Organization", organization_name))
    if username:
        details.append(("Username", username))
    if purpose == "reset":
        subject = "Reset your Attestra password"
        lead = "Reset your Attestra password"
        body = (
            "An administrator requested a password reset for your Attestra account. "
            "Use the button below to choose a new password."
        )
        cta = "Reset password"
        notice = (
            "If you did not expect this email, you can ignore it - your password will not change. "
            "Contact your administrator if you have questions."
        )
        text = (
            f"Reset your Attestra password\n\n"
            f"Hello {who},\n\n"
            f"{body}\n\n"
            f"{expiry_line}\n\n"
            f"{link}\n\n"
            f"Security notice: {notice}\n"
        )
    else:
        subject = "You are invited to Attestra"
        lead = "You are invited to Attestra"
        body = (
            "An administrator invited you to Attestra. "
            "Use the button below to create your account and set a password."
        )
        cta = "Accept invite"
        notice = (
            "If you were not expecting this invitation, you can ignore this email. "
            "Contact your administrator if you have questions."
        )
        text = (
            f"You are invited to Attestra\n\n"
            f"Hello {who},\n\n"
            f"{body}\n\n"
            f"{expiry_line}\n\n"
            f"{link}\n\n"
            f"Security notice: {notice}\n"
        )
    html = _auth_link_html(
        header_title="Attestra",
        header_subtitle=lead,
        who=who,
        lead=lead,
        body=body,
        detail_rows=details,
        cta_label=cta,
        link=link,
        expiry_line=expiry_line,
        security_notice=notice,
    )
    return send_email(to, subject, text, html=html)


def _escape(value: str) -> str:
    return html_lib.escape(str(value or ""), quote=True)


def _welcome_html(
    *,
    who: str,
    organization_name: str,
    username: str,
    sign_in: str,
    hero_url: str = "",
    learn_more_url: str = "https://anthive.tech/attestra.html",
    current_year: int | None = None,
) -> str:
    """Governance / evidence / attestation welcome (not a scanner-dashboard pitch).

    Portal light theme (Deep Navy / Steel Blue / muted cyan on soft grey + white
    cards), one primary workspace CTA, five lifecycle steps, then first-run
    authorisation checklist. Fluid ``max-width:720px``, email-safe tables.
    No Unicode emdash.
    """
    who_e = _escape(who)
    org_e = _escape(organization_name)
    user_e = _escape(username)
    sign_e = _escape(sign_in)
    learn_e = _escape(learn_more_url)
    year = int(current_year or datetime.date.today().year)
    preheader = _escape(
        f"Your {organization_name} workspace is ready. From findings to signed attestation."
    )
    hero_block = ""
    if hero_url:
        hero_e = _escape(hero_url)
        hero_block = f"""
          <tr>
            <td style="padding:0;line-height:0;font-size:0;background:{_CARD};">
              <a href="{sign_e}" style="display:block;text-decoration:none;">
                <img src="{hero_e}" width="720" alt="Attestra assessment lifecycle"
                     style="display:block;width:100%;max-width:720px;height:auto;border:0;">
              </a>
            </td>
          </tr>"""

    def _step(num: str, title: str, body: str) -> str:
        return f"""
                <tr>
                  <td style="padding:0 0 14px;">
                    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="width:100%;">
                      <tr>
                        <td width="40" valign="top" style="width:40px;padding-top:1px;">
                          <span style="display:inline-block;min-width:32px;padding:4px 0;text-align:center;border-radius:6px;background:{_SOFT};color:{_NAVY};border:1px solid {_RULE};font-size:12px;font-weight:700;letter-spacing:0.04em;">{num}</span>
                        </td>
                        <td valign="top" style="padding-left:10px;">
                          <p style="margin:0;font-size:13px;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:{_TITLE};line-height:1.35;">{title}</p>
                          <p style="margin:4px 0 0;font-size:13px;color:{_QUIET};line-height:1.5;">{body}</p>
                        </td>
                      </tr>
                    </table>
                  </td>
                </tr>"""

    lifecycle = "".join(
        [
            _step(
                "01",
                "Authorise &amp; establish scope",
                "Create structured security engagements, define assessment scope, establish domain ownership, "
                "select applicable compliance frameworks, and record signed testing permission before executing scans.",
            ),
            _step(
                "02",
                "Test &amp; discover",
                "Execute integrated security assessments using tools such as OWASP ZAP, Nuclei, Trivy, Semgrep, "
                "Gitleaks, Checkov and other supported scanners. Alternatively, import results from your existing "
                "security testing tools.",
            ),
            _step(
                "03",
                "Consolidate &amp; validate",
                "Bring fragmented scanner outputs into a unified findings repository. Deduplicate observations, "
                "classify vulnerabilities, prioritise risk, and maintain structured remediation information.",
            ),
            _step(
                "04",
                "Preserve evidence &amp; assess compliance",
                "Maintain SHA-256 hashed evidence, map findings to applicable security controls and compliance "
                "frameworks, and record assessor decisions with supporting rationale.",
            ),
            _step(
                "05",
                "Review, approve &amp; attest",
                "Generate technical, executive, compliance and attestation reports. Submit reports for quality "
                "assurance, obtain lead sign-off, and produce signed, tamper-evident deliverables with verification support.",
            ),
        ]
    )

    first_steps = [
        "Register or identify the target assets.",
        "Verify ownership of the target domain.",
        "Define the engagement scope and applicable frameworks.",
        "Record the signed permission to conduct security testing.",
        "Begin your authorised assessment or import existing findings.",
    ]
    first_rows = ""
    for i, line in enumerate(first_steps, 1):
        first_rows += f"""
                <tr>
                  <td style="padding:0 0 8px;font-size:13px;line-height:1.45;color:{_QUIET};">
                    <strong style="color:{_TITLE};">{i}.</strong> {_escape(line)}
                  </td>
                </tr>"""

    return f"""<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="x-apple-disable-message-reformatting">
<title>Welcome to Attestra - From findings to signed attestation</title>
<!--[if mso]>
<style type="text/css">
  table, td {{ font-family: Arial, Helvetica, sans-serif !important; }}
</style>
<![endif]-->
<style type="text/css">
  html, body {{ margin:0 !important; padding:0 !important; width:100% !important; }}
  body {{ -webkit-text-size-adjust:100%; -ms-text-size-adjust:100%; background:{_BG} !important; }}
  img {{ border:0; height:auto; line-height:100%; outline:none; text-decoration:none; -ms-interpolation-mode:bicubic; }}
  table {{ border-collapse:collapse !important; }}
  .em-card {{ width:100% !important; max-width:720px !important; }}
  .em-pad {{ padding-left:16px !important; padding-right:16px !important; }}
  .em-cta a {{ display:block !important; width:100% !important; box-sizing:border-box !important; text-align:center !important; }}
  @media only screen and (max-width: 720px) {{
    .em-shell {{ padding:0 !important; }}
    .em-card {{ max-width:100% !important; border-radius:0 !important; border-left:0 !important; border-right:0 !important; }}
    .em-pad {{ padding-left:12px !important; padding-right:12px !important; }}
    .em-split {{ display:block !important; width:100% !important; max-width:100% !important; border-left:0 !important; padding:10px 12px !important; }}
  }}
</style>
</head>
<body style="margin:0;padding:0;width:100%;background:{_BG};font-family:Arial,Helvetica,sans-serif;color:{_TITLE};">
  <div style="display:none;max-height:0;overflow:hidden;mso-hide:all;">{preheader}&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;&nbsp;&zwnj;</div>
  <table role="presentation" class="em-shell" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;background:{_BG};margin:0;padding:0;">
    <tr>
      <td align="center" style="padding:0;margin:0;">
        <!--[if mso]>
        <table role="presentation" width="720" cellspacing="0" cellpadding="0" border="0"><tr><td>
        <![endif]-->
        <table role="presentation" class="em-card" width="100%" cellspacing="0" cellpadding="0" border="0"
               style="width:100%;max-width:720px;background:{_CARD};border:1px solid {_RULE};overflow:hidden;">

          <!-- Portal light brand header (Deep Navy accent, same as app buttons) -->
          <tr>
            <td class="em-pad" style="background:{_NAVY};padding:24px 16px 22px;">
              <p style="margin:0;font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#C9D6E4;font-family:Arial,Helvetica,sans-serif;">Security testing &amp; attestation platform</p>
              <p style="margin:10px 0 0;font-size:13px;letter-spacing:0.14em;text-transform:uppercase;color:#FFFFFF;font-family:Arial,Helvetica,sans-serif;font-weight:700;">Welcome to Attestra</p>
              <p style="margin:12px 0 0;font-size:24px;font-weight:700;color:#FFFFFF;font-family:Arial,Helvetica,sans-serif;line-height:1.25;">From findings to signed attestation.</p>
              <p style="margin:12px 0 0;font-size:14px;line-height:1.55;color:#D7E0E8;font-family:Arial,Helvetica,sans-serif;">
                Security assessment governance, evidence, and attestation - not another scanner dashboard.
              </p>
            </td>
          </tr>

          {hero_block}

          <!-- Intro -->
          <tr>
            <td class="em-pad" style="padding:22px 16px 8px;font-family:Arial,Helvetica,sans-serif;">
              <p style="margin:0 0 10px;font-size:16px;color:{_TITLE};">Hello {who_e},</p>
              <p style="margin:0 0 10px;font-size:18px;font-weight:700;color:{_TITLE};line-height:1.35;">Your security assurance journey starts here.</p>
              <p style="margin:0 0 12px;font-size:14px;line-height:1.55;color:{_QUIET};">
                Your <strong style="color:{_TITLE};">{org_e}</strong> workspace has been successfully created.
              </p>
              <p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:{_QUIET};">
                Welcome to <strong style="color:{_TITLE};">Attestra</strong> - the security testing and attestation platform
                that transforms fragmented security assessment results into structured, reviewed, and verifiable security assurance.
              </p>

              <p style="margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{_STEEL};">From findings to signed attestation.</p>
              <p style="margin:0 0 12px;font-size:14px;line-height:1.6;color:{_QUIET};">
                Security testing is more than discovering vulnerabilities. It is about establishing what was tested,
                proving that testing was authorised, validating what was found, preserving the evidence, assessing compliance,
                and producing reports that can be independently verified.
              </p>
              <p style="margin:0 0 20px;font-size:14px;line-height:1.55;color:{_TITLE};font-weight:600;">
                Attestra brings these activities together in one integrated assessment lifecycle.
              </p>

              <p style="margin:0 0 14px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{_TITLE};">
                One platform. The complete security assessment lifecycle.
              </p>
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin:0 0 8px;">
                {lifecycle}
              </table>
            </td>
          </tr>

          <!-- Workspace details + CTA -->
          <tr>
            <td class="em-pad" style="padding:8px 16px 8px;font-family:Arial,Helvetica,sans-serif;">
              <p style="margin:0 0 12px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{_TITLE};">Your workspace details</p>
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin:0 0 16px;background:{_SOFT};border:1px solid {_RULE};border-radius:8px;">
                <tr>
                  <td class="em-split" style="padding:12px 14px;">
                    <p style="margin:0 0 8px;font-size:13px;color:{_QUIET};"><strong style="color:{_TITLE};">Organization:</strong> {org_e}</p>
                    <p style="margin:0 0 8px;font-size:13px;color:{_QUIET};"><strong style="color:{_TITLE};">Username:</strong> <span style="font-family:Consolas,'Courier New',monospace;color:{_TITLE};">{user_e}</span></p>
                    <p style="margin:0;font-size:13px;color:{_QUIET};"><strong style="color:{_TITLE};">Platform:</strong> Attestra</p>
                  </td>
                </tr>
              </table>

              <table role="presentation" class="em-cta" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin:0 0 20px;">
                <tr>
                  <td align="center" bgcolor="{_NAVY}" style="background:{_NAVY};border-radius:8px;">
                    <!--[if mso]>
                    <v:roundrect xmlns:v="urn:schemas-microsoft-com:vml" href="{sign_e}" style="height:50px;v-text-anchor:middle;width:680px;" arcsize="12%" stroke="f" fillcolor="{_NAVY}">
                      <w:anchorlock/>
                      <center style="color:#ffffff;font-family:Arial,sans-serif;font-size:15px;font-weight:bold;">Access your Attestra workspace</center>
                    </v:roundrect>
                    <![endif]-->
                    <!--[if !mso]><!-- -->
                    <a href="{sign_e}" style="display:block;width:100%;box-sizing:border-box;padding:15px 12px;font-size:15px;font-weight:700;letter-spacing:0.04em;text-transform:uppercase;color:#FFFFFF;text-decoration:none;text-align:center;border-radius:8px;font-family:Arial,Helvetica,sans-serif;line-height:1.2;">
                      Access your Attestra workspace
                    </a>
                    <!--<![endif]-->
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- First steps -->
          <tr>
            <td class="em-pad" style="padding:4px 16px 16px;font-family:Arial,Helvetica,sans-serif;">
              <p style="margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{_TITLE};">Your first step towards security assurance</p>
              <p style="margin:0 0 10px;font-size:14px;color:{_QUIET};">Start by establishing your assessment engagement.</p>
              <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="width:100%;margin:0 0 12px;">
                {first_rows}
              </table>
              <p style="margin:0 0 18px;font-size:14px;font-weight:700;color:{_TITLE};line-height:1.45;">
                Every assessment starts with authorisation. Every attestation is backed by evidence.
              </p>

              <p style="margin:0 0 8px;font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:{_TITLE};">Built for security &amp; compliance assurance</p>
              <p style="margin:0 0 18px;font-size:13px;line-height:1.55;color:{_QUIET};">
                PCI DSS v4.0.1 &nbsp;|&nbsp; ISO/IEC 27001:2022 &nbsp;|&nbsp; SOC 2 &nbsp;|&nbsp; OWASP ASVS &nbsp;|&nbsp; SEBI CSCRF &nbsp;|&nbsp; CERT-In and more.
              </p>

              <p style="margin:0 0 6px;font-size:14px;font-weight:700;color:{_TITLE};">Explore Attestra</p>
              <p style="margin:0 0 8px;font-size:13px;line-height:1.5;color:{_QUIET};">
                Discover how Attestra connects security testing, evidence management, compliance assessment and signed reporting.
              </p>
              <p style="margin:0;font-size:13px;">
                <a href="{learn_e}" style="color:{_NAVY};text-decoration:underline;">{learn_e}</a>
              </p>
            </td>
          </tr>

          <!-- Footer -->
          <tr>
            <td class="em-pad" style="padding:16px;border-top:1px solid {_RULE};background:{_TILE};font-family:Arial,Helvetica,sans-serif;">
              <p style="margin:0;font-size:15px;font-weight:700;color:{_TITLE};">Attestra</p>
              <p style="margin:4px 0 0;font-size:13px;font-style:italic;color:{_QUIET};">From findings to signed attestation.</p>
              <p style="margin:8px 0 0;font-size:12px;color:{_QUIET};">Security testing &amp; attestation platform</p>
              <p style="margin:4px 0 0;font-size:12px;color:{_QUIET};">A product by <strong style="color:{_TITLE};">AntHive Tech</strong></p>
              <p style="margin:12px 0 0;font-size:12px;color:{_QUIET};">&copy; {year} AntHive Tech. All rights reserved.</p>
              <p style="margin:14px 0 0;font-size:12px;line-height:1.5;color:{_QUIET};">
                <strong style="color:{_TITLE};">Security notice:</strong> This email confirms your account registration.
                Your password is never included in this email. If you did not create this account, please contact your administrator.
              </p>
            </td>
          </tr>
        </table>
        <!--[if mso]></td></tr></table><![endif]-->
      </td>
    </tr>
  </table>
</body>
</html>
"""


def send_welcome(
    to: str,
    *,
    username: str,
    organization_name: str,
    display_name: str = "",
    login_url: str | None = None,
) -> bool:
    """Welcome acknowledgement after customer self-service registration.

    Positions Attestra as a security assessment governance, evidence, and
    attestation platform (not a scanner dashboard). Portal light theme (Deep Navy
    / Steel Blue); one workspace CTA; lifecycle + first-run authorisation steps.
    Sign-in from [[public_base_url]]. Never includes the password.
    """
    if not to:
        return False
    base = public_base_url(override=login_url)
    _warn_weak_public_url(base, context="welcome email")
    sign_in = f"{base}/login" if base else "/login"
    hero_url = f"{base}/static/email/welcome-hero.jpg" if base and not _is_weak_public_url(base) else ""
    who = (display_name or username or "").strip() or username
    year = datetime.date.today().year
    subject = (
        f"Welcome to Attestra - {organization_name} is ready"
        if organization_name
        else "Welcome to Attestra - From findings to signed attestation"
    )
    text = (
        f"WELCOME TO ATTESTRA\n\n"
        f"Hello {who},\n\n"
        f"Your security assurance journey starts here.\n\n"
        f"Your {organization_name} workspace has been successfully created.\n\n"
        f"Welcome to Attestra - the security testing and attestation platform that "
        f"transforms fragmented security assessment results into structured, reviewed, "
        f"and verifiable security assurance.\n\n"
        f"FROM FINDINGS TO SIGNED ATTESTATION.\n\n"
        f"Security testing is more than discovering vulnerabilities. It is about "
        f"establishing what was tested, proving that testing was authorised, validating "
        f"what was found, preserving the evidence, assessing compliance, and producing "
        f"reports that can be independently verified.\n\n"
        f"Attestra brings these activities together in one integrated assessment lifecycle.\n\n"
        f"ONE PLATFORM. THE COMPLETE SECURITY ASSESSMENT LIFECYCLE.\n\n"
        f"01 - AUTHORISE & ESTABLISH SCOPE\n"
        f"Create structured security engagements, define assessment scope, establish "
        f"domain ownership, select applicable compliance frameworks, and record signed "
        f"testing permission before executing scans.\n\n"
        f"02 - TEST & DISCOVER\n"
        f"Execute integrated security assessments using tools such as OWASP ZAP, Nuclei, "
        f"Trivy, Semgrep, Gitleaks, Checkov and other supported scanners. Alternatively, "
        f"import results from your existing security testing tools.\n\n"
        f"03 - CONSOLIDATE & VALIDATE\n"
        f"Bring fragmented scanner outputs into a unified findings repository. Deduplicate "
        f"observations, classify vulnerabilities, prioritise risk, and maintain structured "
        f"remediation information.\n\n"
        f"04 - PRESERVE EVIDENCE & ASSESS COMPLIANCE\n"
        f"Maintain SHA-256 hashed evidence, map findings to applicable security controls "
        f"and compliance frameworks, and record assessor decisions with supporting rationale.\n\n"
        f"05 - REVIEW, APPROVE & ATTEST\n"
        f"Generate technical, executive, compliance and attestation reports. Submit reports "
        f"for quality assurance, obtain lead sign-off, and produce signed, tamper-evident "
        f"deliverables with verification support.\n\n"
        f"YOUR WORKSPACE DETAILS\n"
        f"Organization: {organization_name}\n"
        f"Username: {username}\n"
        f"Platform: Attestra\n\n"
        f"Access your Attestra workspace:\n{sign_in}\n\n"
        f"YOUR FIRST STEP TOWARDS SECURITY ASSURANCE\n"
        f"Start by establishing your assessment engagement.\n"
        f"1. Register or identify the target assets.\n"
        f"2. Verify ownership of the target domain.\n"
        f"3. Define the engagement scope and applicable frameworks.\n"
        f"4. Record the signed permission to conduct security testing.\n"
        f"5. Begin your authorised assessment or import existing findings.\n\n"
        f"Every assessment starts with authorisation. Every attestation is backed by evidence.\n\n"
        f"BUILT FOR SECURITY & COMPLIANCE ASSURANCE\n"
        f"PCI DSS v4.0.1 | ISO/IEC 27001:2022 | SOC 2 | OWASP ASVS | SEBI CSCRF | CERT-In and more.\n\n"
        f"Explore Attestra:\nhttps://anthive.tech/attestra.html\n\n"
        f"Attestra\nFrom findings to signed attestation.\n"
        f"Security testing & attestation platform\n"
        f"© {year} AntHive Tech. All rights reserved.\n\n"
        f"Security notice: This email confirms your account registration. Your password "
        f"is never included in this email. If you did not create this account, please "
        f"contact your administrator.\n"
    )
    html = _welcome_html(
        who=who,
        organization_name=organization_name,
        username=username,
        sign_in=sign_in,
        hero_url=hero_url,
        current_year=year,
    )
    return send_email(to, subject, text, html=html)
