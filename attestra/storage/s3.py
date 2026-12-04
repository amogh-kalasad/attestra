"""S3 / SeaweedFS storage backend (optional boto3)."""

from __future__ import annotations

import hashlib
import logging

from attestra import config
from attestra.storage.local import StorageError

log = logging.getLogger("attestra.storage.s3")


class S3Storage:
    """Object storage with Object Lock when the bucket supports it.

    Requires ``boto3`` and ``ATTESTRA_S3_BUCKET``. Credentials come from the
    default boto3 chain (EC2 instance role on Compose; IRSA on EKS).
    """

    def __init__(self):
        try:
            import boto3
        except ImportError as exc:
            raise StorageError("boto3 is required for S3 storage; pip install attestra[s3]") from exc
        bucket = config.S3_BUCKET
        if not bucket:
            raise StorageError("ATTESTRA_S3_BUCKET is required for S3 storage")
        self.bucket = bucket
        kwargs = {}
        if config.S3_ENDPOINT:
            kwargs["endpoint_url"] = config.S3_ENDPOINT
        self.client = boto3.client("s3", **kwargs)

    def put(self, key: str, data: bytes) -> str:
        uri = f"s3://{self.bucket}/{key}"
        if self.exists(uri):
            try:
                if self.get(uri) == data:
                    self._soft_register(uri, data, key=key, etag="")
                    return uri
            except Exception:
                pass
            raise StorageError(f"refusing overwrite of existing object: {key}")
        extra = {}
        if config.S3_OBJECT_LOCK:
            extra["ObjectLockMode"] = "COMPLIANCE"
            # Retention days left to bucket default when not set
        resp = self.client.put_object(Bucket=self.bucket, Key=key, Body=data, **extra)
        etag = str((resp or {}).get("ETag") or "").strip('"')
        self._soft_register(uri, data, key=key, etag=etag)
        return uri

    def get(self, uri: str) -> bytes:
        bucket, key = self._parse(uri)
        obj = self.client.get_object(Bucket=bucket, Key=key)
        return obj["Body"].read()

    def exists(self, uri: str) -> bool:
        bucket, key = self._parse(uri)
        try:
            self.client.head_object(Bucket=bucket, Key=key)
            return True
        except Exception:
            return False

    def _parse(self, uri: str) -> tuple[str, str]:
        """Return (bucket, key). Cross-bucket URIs are refused (pin to configured bucket)."""
        if uri.startswith("s3://"):
            rest = uri[5:]
            bucket, _, key = rest.partition("/")
            if bucket and bucket != self.bucket:
                raise StorageError(f"s3 URI bucket {bucket!r} does not match ATTESTRA_S3_BUCKET")
            return self.bucket, key
        return self.bucket, uri

    def _soft_register(self, uri: str, data: bytes, *, key: str, etag: str) -> None:
        """Best-effort artifacts inventory; put durability wins if Mongo register fails."""
        try:
            from attestra.persistence.mongo.client import get_db
            from attestra.persistence.mongo.repositories.ops import ArtifactRepository
            from attestra.persistence.mongo.tenant import SYSTEM_SCOPE

            sha = hashlib.sha256(data).hexdigest()
            ArtifactRepository(get_db(), tenant_ids=SYSTEM_SCOPE).register(
                uri,
                sha,
                gridfs_id=None,
                key=key,
                size=len(data),
                backend="s3",
                etag=etag or "",
                bucket=self.bucket,
            )
        except Exception as exc:  # noqa: BLE001 — inventory must not undo a successful put
            log.warning("s3 artifact register soft-fail uri=%s: %s", uri, exc)
