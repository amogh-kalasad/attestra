"""Report signing: Ed25519 (customer-verifiable) with HMAC-SHA256 fallback.

Key sources, highest priority first:

1. ``ATTESTRA_REPORT_SIGNING_KEY`` (or a file at ``ATTESTRA_REPORT_SIGNING_KEY_FILE``):
   an Ed25519 private key as PKCS#8 PEM or a base64 32-byte seed. Resolved through
   [[attestra/secret_store.py#get_secret]], so Vault/OpenBao, AWS Secrets Manager (via env or
   CSI/External Secrets mounts) and Kubernetes Secrets all work. Never written to disk.
2. Legacy key files under ``DATA_DIR/keys`` (``signing_ed25519.pem``, ``signing.key``), kept so
   existing single-host deployments keep verifying old reports.
3. First-use generation into ``DATA_DIR/keys`` — **only** outside staging/production, or when
   ``ATTESTRA_REPORT_SIGNING_ALLOW_FILE_KEY=1`` asserts the data volume is durable and shared.

A container platform that replaces pods must use (1): a key regenerated on an ephemeral
filesystem would make every previously signed report fail verification and give each replica a
different key. ``ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS`` (comma-separated base64 raw
Ed25519 public keys) keeps reports signed before a rotation verifiable. Legacy
``hmac-sha256:...`` signatures still verify.
"""
# @lat: [[reports#Signing]]

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import threading
from base64 import b64decode, b64encode
from pathlib import Path

from attestra import config

ALGORITHM_HMAC = "hmac-sha256"
ALGORITHM_ED25519 = "ed25519"

_PRODUCTION_LIKE = frozenset({"staging", "production"})
_lock = threading.Lock()
_parsed: dict[str, object] = {}


class SigningKeyError(RuntimeError):
    """No usable signing key; signing must not silently fall back to an ephemeral key."""


def _secret_value(name: str, env_var: str) -> str:
    """Secret from the configured provider, the env var, or a mounted ``<ENV_VAR>_FILE``."""
    raw = (os.environ.get(env_var) or "").strip()
    file_path = (os.environ.get(f"{env_var}_FILE") or "").strip()
    if not raw and file_path:
        try:
            raw = Path(file_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise SigningKeyError(f"{env_var}_FILE is set but unreadable: {type(exc).__name__}") from None
    from attestra.secret_store import get_secret

    return (get_secret(name, raw) or "").strip()


def _file_keys_allowed() -> bool:
    """Generating keys on local disk is a dev convenience; production must bring its own key."""
    if (os.environ.get("ATTESTRA_REPORT_SIGNING_ALLOW_FILE_KEY") or "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        env = config.parse_app_env()
    except Exception:  # noqa: BLE001 - an invalid APP_ENV is reported by validate_runtime_config
        env = None
    return env not in _PRODUCTION_LIKE


def _load_private_key(text: str):
    """Parse PKCS#8 PEM or a base64 32-byte seed. Raises SigningKeyError on bad input."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    with _lock:
        cached = _parsed.get(text)
    if cached is not None:
        return cached
    try:
        if "BEGIN" in text:
            key = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise SigningKeyError("ATTESTRA_REPORT_SIGNING_KEY must be an Ed25519 private key")
        else:
            seed = b64decode(text, validate=True)
            if len(seed) != 32:
                raise SigningKeyError("ATTESTRA_REPORT_SIGNING_KEY base64 seed must decode to 32 bytes")
            key = Ed25519PrivateKey.from_private_bytes(seed)
    except SigningKeyError:
        raise
    except Exception:  # noqa: BLE001 - never echo key material in the error
        raise SigningKeyError("ATTESTRA_REPORT_SIGNING_KEY is not a valid Ed25519 key (PEM or base64 seed)") from None
    with _lock:
        _parsed[text] = key
    return key


def _create_once(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` with ``data`` unless it already exists; safe across threads and processes.

    The content is written to a private temp file and hard-linked into place: the link is atomic
    and fails if another thread/process got there first, so a reader never sees a partial key and
    two writers never overwrite each other's (read-only) key file.
    """
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        try:
            os.link(tmp, path)
        except FileExistsError:
            return  # someone else created it first: use theirs
    finally:
        # Remove the temp name BEFORE restricting the mode: both names share one inode, and a
        # read-only inode cannot be unlinked on Windows.
        tmp.unlink(missing_ok=True)
    try:
        path.chmod(mode)
    except OSError:
        pass


def _hmac_key() -> bytes:
    configured = _secret_value("report_signing_hmac_key", "ATTESTRA_REPORT_SIGNING_HMAC_KEY")
    if configured:
        try:
            return bytes.fromhex(configured)
        except ValueError:
            raise SigningKeyError("ATTESTRA_REPORT_SIGNING_HMAC_KEY must be hex") from None
    config.ensure_dirs()
    path = config.DATA_DIR / "keys" / "signing.key"
    if not path.exists():
        if not _file_keys_allowed():
            raise SigningKeyError(
                "no HMAC signing key configured; set ATTESTRA_REPORT_SIGNING_HMAC_KEY "
                "(or ATTESTRA_REPORT_SIGNING_ALLOW_FILE_KEY=1 on a durable shared volume)"
            )
        _create_once(path, secrets.token_hex(32).encode("ascii"), 0o400)
    return bytes.fromhex(path.read_text(encoding="utf-8").strip())


def hmac_key_id() -> str:
    return hashlib.sha256(_hmac_key()).hexdigest()[:16]


def _ed25519_paths() -> tuple[Path, Path]:
    config.ensure_dirs()
    keys = config.DATA_DIR / "keys"
    return keys / "signing_ed25519.pem", keys / "signing.pub"


def key_source() -> str:
    """Where the active Ed25519 key comes from: ``secret``, ``file``, or ``none`` (would generate)."""
    if _secret_value("report_signing_key", "ATTESTRA_REPORT_SIGNING_KEY"):
        return "secret"
    priv_path, _ = _ed25519_paths()
    return "file" if priv_path.exists() else "none"


def _ensure_ed25519():
    """Return the Ed25519 private key (configured secret, legacy file, or dev-only generation).

    Returns None only when ``cryptography`` is unavailable.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        return None
    configured = _secret_value("report_signing_key", "ATTESTRA_REPORT_SIGNING_KEY")
    if configured:
        return _load_private_key(configured)
    priv_path, pub_path = _ed25519_paths()
    if priv_path.exists():
        return serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not _file_keys_allowed():
        raise SigningKeyError(
            "no report signing key configured; set ATTESTRA_REPORT_SIGNING_KEY (or "
            "ATTESTRA_REPORT_SIGNING_KEY_FILE) from your secret store — generating a key on a "
            "container filesystem would invalidate every signature when the container is replaced"
        )
    key = Ed25519PrivateKey.generate()
    _create_once(
        priv_path,
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ),
        0o400,
    )
    # Whoever created the file first wins; every caller then uses that one key.
    key = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    _create_once(pub_path, _raw_public_b64(key).encode("ascii"), 0o444)
    return key


def _raw_public_b64(key) -> str:
    from cryptography.hazmat.primitives import serialization

    raw = key.public_key().public_bytes(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    return b64encode(raw).decode("ascii")


def public_key_b64() -> str | None:
    """Current Ed25519 public key (base64 raw), for customers verifying outside Attestra."""
    if key_source() == "secret":
        key = _ensure_ed25519()
        return _raw_public_b64(key) if key is not None else None
    _, pub_path = _ed25519_paths()
    if pub_path.exists():
        return pub_path.read_text(encoding="utf-8").strip()
    key = _ensure_ed25519()
    if key is None:
        return None
    return pub_path.read_text(encoding="utf-8").strip() if pub_path.exists() else _raw_public_b64(key)


def previous_public_keys() -> list[str]:
    raw = os.environ.get("ATTESTRA_REPORT_SIGNING_PREVIOUS_PUBLIC_KEYS") or ""
    return [k.strip() for k in raw.split(",") if k.strip()]


def validate_configured() -> None:
    """Startup check: production-like environments must have a durable signing key.

    Raises ``config.ConfigurationError`` so API and worker refuse to start instead of signing
    reports with a key that disappears with the container.
    """
    try:
        source = key_source()
        if source == "secret":
            _ensure_ed25519()  # parse now: a malformed key fails startup, not the first signature
        elif source == "none" and not _file_keys_allowed():
            raise SigningKeyError(
                "APP_ENV is staging/production but no report signing key is configured: set "
                "ATTESTRA_REPORT_SIGNING_KEY (or ATTESTRA_REPORT_SIGNING_KEY_FILE)"
            )
    except SigningKeyError as exc:
        raise config.ConfigurationError(str(exc)) from None


def sign(sha256_hex: str) -> str:
    """Sign digest; prefer Ed25519, fall back to HMAC."""
    key = _ensure_ed25519()
    if key is not None:
        sig = key.sign(sha256_hex.encode("utf-8"))
        return f"{ALGORITHM_ED25519}:{b64encode(sig).decode('ascii')}"
    mac = hmac.new(_hmac_key(), sha256_hex.encode(), hashlib.sha256).hexdigest()
    return f"{ALGORITHM_HMAC}:{hmac_key_id()}:{mac}"


def algorithm_of(signature: str) -> str:
    if not signature:
        return ""
    return signature.split(":", 1)[0]


def _verify_ed25519(pub_b64: str, signature_b64: str, message: bytes) -> bool:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    try:
        Ed25519PublicKey.from_public_bytes(b64decode(pub_b64)).verify(b64decode(signature_b64), message)
        return True
    except Exception:  # noqa: BLE001
        return False


def verify(sha256_hex: str, signature: str) -> bool:
    try:
        parts = signature.split(":")
        alg = parts[0]
    except (AttributeError, IndexError):
        return False
    if alg == ALGORITHM_HMAC:
        if len(parts) != 3:
            return False
        _, kid, mac = parts
        try:
            if kid != hmac_key_id():
                return False
            expected = hmac.new(_hmac_key(), sha256_hex.encode(), hashlib.sha256).hexdigest()
        except SigningKeyError:
            return False
        return hmac.compare_digest(expected, mac)
    if alg == ALGORITHM_ED25519:
        if len(parts) != 2:
            return False
        try:
            import cryptography  # noqa: F401
        except ImportError:
            return False
        message = sha256_hex.encode("utf-8")
        try:
            current = public_key_b64()
        except SigningKeyError:
            current = None
        candidates = ([current] if current else []) + previous_public_keys()
        return any(_verify_ed25519(pub, parts[1], message) for pub in candidates)
    return False


def generate_private_key_pem() -> tuple[str, str]:
    """New Ed25519 key for provisioning a secret store: ``(pkcs8_pem, public_b64)``. Not persisted."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return pem, _raw_public_b64(key)


def export_file_key_pem() -> str:
    """Existing ``DATA_DIR/keys`` private key, for moving it into a secret store unchanged."""
    priv_path, _ = _ed25519_paths()
    if not priv_path.exists():
        raise SigningKeyError(f"no file signing key at {priv_path}")
    return priv_path.read_text(encoding="utf-8")


# Back-compat aliases used by older docs/tests
ALGORITHM = ALGORITHM_HMAC


def key_id() -> str:
    return hmac_key_id()
