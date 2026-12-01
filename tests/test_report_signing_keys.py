"""DATA-001: report signing keys come from a durable secret, never an ephemeral container disk."""
# @lat: [[tests#Report signing keys]]

from __future__ import annotations

import shutil
from base64 import b64encode

import pytest

from attestra.reports import signing


@pytest.fixture
def data_dir(tmp_path, monkeypatch):
    import attestra.config as cfg

    d = tmp_path / "data"
    monkeypatch.setattr(cfg, "DATA_DIR", d)
    for var in ("ATTESTRA_REPORT_SIGNING_KEY", "ATTESTRA_REPORT_SIGNING_KEY_FILE", "ATTESTRA_REPORT_SIGNING_HMAC_KEY",
                "ATTESTRA_REPORT_SIGNING_ALLOW_FILE_KEY", "ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS", "APP_ENV"):
        monkeypatch.delenv(var, raising=False)
    return d


def _wipe(d):
    """Simulate a replaced container: its /data is gone (key files are read-only, 0o400)."""
    import os
    import stat

    def _force(func, path, _exc):
        os.chmod(path, stat.S_IWRITE)
        func(path)

    if d.exists():
        shutil.rmtree(d, onexc=_force)


def _keys_dir_files(d):
    k = d / "keys"
    return sorted(p.name for p in k.iterdir()) if k.exists() else []


# @lat: [[tests#Report signing keys#Configured key survives container replacement]]
def test_configured_key_survives_container_replacement(data_dir, monkeypatch):
    pem, pub = signing.generate_private_key_pem()
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", pem)
    sig = signing.sign("ab" * 32)
    assert sig.startswith("ed25519:")
    assert signing.key_source() == "secret" and signing.public_key_b64() == pub
    assert _keys_dir_files(data_dir) == []  # nothing written to the container filesystem
    _wipe(data_dir)  # new container: empty /data
    assert signing.verify("ab" * 32, sig)


def test_base64_seed_and_mounted_file(data_dir, monkeypatch, tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    seed = Ed25519PrivateKey.generate().private_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", b64encode(seed).decode())
    assert signing.verify("cd" * 32, signing.sign("cd" * 32))
    monkeypatch.delenv("ATTESTRA_REPORT_SIGNING_KEY")
    pem, pub = signing.generate_private_key_pem()
    secret_file = tmp_path / "mounted-key.pem"
    secret_file.write_text(pem, encoding="utf-8")
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY_FILE", str(secret_file))
    assert signing.public_key_b64() == pub


def test_invalid_key_fails_startup_without_echoing_it(data_dir, monkeypatch):
    import attestra.config as cfg

    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", "not-a-key-SENTINEL")
    with pytest.raises(cfg.ConfigurationError) as exc:
        signing.validate_configured()
    assert "SENTINEL" not in str(exc.value)


# @lat: [[tests#Report signing keys#Production refuses ephemeral keys]]
@pytest.mark.parametrize("env", ["staging", "production"])
def test_production_refuses_to_generate_a_key(data_dir, monkeypatch, env):
    import attestra.config as cfg

    monkeypatch.setenv("APP_ENV", env)
    with pytest.raises(cfg.ConfigurationError, match="ATTESTRA_REPORT_SIGNING_KEY"):
        signing.validate_configured()
    with pytest.raises(signing.SigningKeyError):
        signing.sign("ef" * 32)
    assert _keys_dir_files(data_dir) == []  # no throwaway key was written


def test_runtime_config_blocks_startup_without_key(data_dir, monkeypatch):
    import attestra.config as cfg

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ATTESTRA_API_KEY_PEPPER", "prod-pepper-not-default")
    monkeypatch.setenv("ATTESTRA_SESSION_SECRET", "prod-session-not-default")
    monkeypatch.setenv("ATTESTRA_MONGODB_URI", "mongodb://db.internal:27017/?replicaSet=rs0")
    with pytest.raises(cfg.ConfigurationError, match="signing key"):
        cfg.validate_runtime_config()
    pem, _ = signing.generate_private_key_pem()
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", pem)
    cfg.validate_runtime_config()  # starts once a durable key is configured


def test_durable_volume_opt_in_and_dev_generation(data_dir, monkeypatch):
    sig = signing.sign("12" * 32)  # APP_ENV unset: local/dev generation still works
    assert "signing_ed25519.pem" in _keys_dir_files(data_dir) and signing.key_source() == "file"
    assert signing.verify("12" * 32, sig)
    monkeypatch.setenv("APP_ENV", "production")
    signing.validate_configured()  # an existing file key on a durable volume is accepted
    _wipe(data_dir)
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_ALLOW_FILE_KEY", "1")
    signing.validate_configured()
    assert signing.sign("34" * 32).startswith("ed25519:")


# @lat: [[tests#Report signing keys#Rotation keeps old reports verifiable]]
def test_rotation_and_file_key_migration(data_dir, monkeypatch):
    old_sig = signing.sign("56" * 32)  # signed with the legacy file key
    exported = signing.export_file_key_pem()
    old_pub = signing.public_key_b64()
    # Migration: move the exact file key into the secret store -> old signatures still verify.
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", exported)
    _wipe(data_dir)
    assert signing.verify("56" * 32, old_sig)
    # Rotation: new key, old public key listed as previous -> old and new both verify.
    new_pem, _ = signing.generate_private_key_pem()
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", new_pem)
    assert not signing.verify("56" * 32, old_sig)
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS", old_pub)
    assert signing.verify("56" * 32, old_sig)
    assert signing.verify("78" * 32, signing.sign("78" * 32))


def test_cli_generate_outputs_loadable_key(capsys, data_dir, monkeypatch):
    from attestra.cli import main

    main(["signing-key", "generate"])
    pem = capsys.readouterr().out
    assert "BEGIN PRIVATE KEY" in pem
    monkeypatch.setenv("ATTESTRA_REPORT_SIGNING_KEY", pem)
    assert signing.verify("9a" * 32, signing.sign("9a" * 32))


# @lat: [[tests#Report signing keys#First-use key creation is race-free]]
def test_first_use_key_creation_is_race_free(data_dir):
    import threading

    sigs: dict[int, str] = {}
    errors: list[Exception] = []
    start = threading.Barrier(8)

    def worker(i):
        try:
            start.wait()
            sigs[i] = signing.sign("ab" * 32)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert not errors, errors
    # One key won: every signature verifies against the single key on disk, and no temp files linger.
    assert all(signing.verify("ab" * 32, s) for s in sigs.values())
    assert sorted(p.name for p in (data_dir / "keys").iterdir()) == ["signing.pub", "signing_ed25519.pem"]
