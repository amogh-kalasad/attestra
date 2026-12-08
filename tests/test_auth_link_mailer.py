"""Branded invite/reset emails via mailer.send_link."""
# @lat: [[interfaces#Email alerts]]

from __future__ import annotations

from email.message import EmailMessage

import pytest

from attestra.users import mailer


@pytest.fixture
def captured_mail():
    sent: list[EmailMessage] = []

    def _deliver(msg: EmailMessage) -> None:
        sent.append(msg)

    mailer.set_deliver(_deliver)
    yield sent
    mailer.set_deliver(None)


def test_send_link_reset_branded_html(captured_mail, monkeypatch):
    monkeypatch.setenv("ATTESTRA_PUBLIC_URL", "https://attestra.example.com")
    ok = mailer.send_link(
        "user@example.com",
        "https://attestra.example.com/reset/tok123",
        purpose="reset",
        username="alice",
        display_name="Alice",
        organization_name="Acme Co",
        ttl_hours=24,
    )
    assert ok is True
    assert len(captured_mail) == 1
    msg = captured_mail[0]
    assert msg["Subject"] == "Reset your Attestra password"
    plain = msg.get_body(preferencelist=("plain",)).get_content()
    html = msg.get_body(preferencelist=("html",)).get_content()
    assert "https://attestra.example.com/reset/tok123" in plain
    assert "expires in 24 hours" in plain.lower()
    assert "Reset password" in html
    assert "#244A73" in html
    assert "alice" in html.lower()
    assert "Acme Co" in html
    assert "—\u2014" not in html and "&mdash;" not in html


def test_send_link_invite_branded_html(captured_mail, monkeypatch):
    monkeypatch.setenv("ATTESTRA_PUBLIC_URL", "https://attestra.example.com")
    ok = mailer.send_link(
        "new@example.com",
        "https://attestra.example.com/invite/tok456",
        purpose="invite",
        ttl_hours=72,
    )
    assert ok is True
    msg = captured_mail[0]
    assert msg["Subject"] == "You are invited to Attestra"
    html = msg.get_body(preferencelist=("html",)).get_content()
    assert "Accept invite" in html
    assert "expires in 72 hours" in html.lower()


def test_send_link_empty_to_skips(captured_mail):
    assert mailer.send_link("", "https://example.com/reset/x", purpose="reset") is False
    assert captured_mail == []
