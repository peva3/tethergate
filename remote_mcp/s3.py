"""Minimal S3-compatible presigned URL support (AWS Signature V4).

Only presigned PUT/GET URLs are generated on the server. The node uploads the
already-encrypted object directly; S3 credentials never leave the server and are
never written to the audit log.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import os
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote, urlsplit

BUCKET_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


class S3ConfigError(RuntimeError):
    pass


def _encode(value: str) -> str:
    return quote(value, safe="-_.~")


def _encode_path(value: str) -> str:
    return quote(value, safe="/-_.~")


@dataclass(frozen=True)
class BackupS3Config:
    endpoint: str
    bucket: str
    access_key: str = field(repr=False)
    secret_key: str = field(repr=False)
    region: str = "us-east-1"
    prefix: str = "remote-mcp-backups"
    path_style: bool = True
    allow_insecure: bool = False
    expires_seconds: int = 21600
    max_bytes: int = 20 * 1024 * 1024 * 1024

    @classmethod
    def from_env(cls) -> "BackupS3Config | None":
        endpoint = os.environ.get("REMOTE_MCP_BACKUP_S3_ENDPOINT", "").strip()
        bucket = os.environ.get("REMOTE_MCP_BACKUP_S3_BUCKET", "").strip()
        access = os.environ.get("REMOTE_MCP_BACKUP_S3_ACCESS_KEY", "").strip()
        secret = os.environ.get("REMOTE_MCP_BACKUP_S3_SECRET_KEY", "").strip()
        supplied = [bool(endpoint), bool(bucket), bool(access), bool(secret)]
        if not any(supplied):
            return None
        if not all(supplied):
            raise S3ConfigError(
                "backup S3 is partially configured; set endpoint, bucket, "
                "access key, and secret key"
            )
        parsed = urlsplit(endpoint)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            raise S3ConfigError("backup S3 endpoint must be an http(s) URL")
        if parsed.query or parsed.fragment:
            raise S3ConfigError("backup S3 endpoint must not contain query/fragment")
        if parsed.username or parsed.password:
            raise S3ConfigError("backup S3 endpoint must not contain credentials")
        allow_insecure = os.environ.get(
            "REMOTE_MCP_BACKUP_ALLOW_INSECURE", ""
        ).strip().lower() in {"1", "true", "yes"}
        if parsed.scheme != "https" and not allow_insecure:
            raise S3ConfigError(
                "backup S3 endpoint must use https (set "
                "REMOTE_MCP_BACKUP_ALLOW_INSECURE=1 only for local tests)"
            )
        if not BUCKET_RE.match(bucket):
            raise S3ConfigError(f"invalid S3 bucket name {bucket!r}")
        region = os.environ.get("REMOTE_MCP_BACKUP_S3_REGION", "us-east-1").strip()
        if not re.match(r"^[A-Za-z0-9-]{1,64}$", region):
            raise S3ConfigError(f"invalid S3 region {region!r}")
        prefix = os.environ.get("REMOTE_MCP_BACKUP_S3_PREFIX", "remote-mcp-backups")
        prefix = prefix.strip().strip("/")
        if prefix and ".." in prefix.split("/"):
            raise S3ConfigError("invalid S3 prefix")
        path_style = os.environ.get(
            "REMOTE_MCP_BACKUP_S3_PATH_STYLE", "1"
        ).strip().lower() not in {"0", "false", "no"}
        try:
            expires = int(os.environ.get("REMOTE_MCP_BACKUP_S3_EXPIRES", "21600"))
            max_bytes = int(
                os.environ.get(
                    "REMOTE_MCP_BACKUP_MAX_BYTES", str(20 * 1024 * 1024 * 1024)
                )
            )
        except ValueError as exc:
            raise S3ConfigError("backup expires/max bytes must be integers") from exc
        if not 60 <= expires <= 604800:
            raise S3ConfigError(
                "S3 presign expiry must be between 60 and 604800 seconds"
            )
        if max_bytes < 1024 * 1024:
            raise S3ConfigError("backup max bytes must be at least 1 MiB")
        return cls(
            endpoint=endpoint.rstrip("/"),
            bucket=bucket,
            region=region,
            access_key=access,
            secret_key=secret,
            prefix=prefix,
            path_style=path_style,
            allow_insecure=allow_insecure,
            expires_seconds=expires,
            max_bytes=max_bytes,
        )

    @property
    def scheme(self) -> str:
        return urlsplit(self.endpoint).scheme

    def object_key(self, node_name: str, backup_id: str, now: _dt.datetime) -> str:
        stamp = now.astimezone(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        parts = [
            part
            for part in (self.prefix, node_name, f"{stamp}-{backup_id}.tar.gz.enc")
            if part
        ]
        return "/".join(parts)

    def _sign(self, method: str, key: str, now: _dt.datetime) -> str:
        parsed = urlsplit(self.endpoint)
        base_path = parsed.path.rstrip("/")
        if self.path_style:
            host = parsed.netloc
            resource = f"{base_path}/{self.bucket}/{_encode_path(key)}"
        else:
            port = f":{parsed.port}" if parsed.port else ""
            host = f"{self.bucket}.{parsed.hostname}{port}"
            resource = f"{base_path}/{_encode_path(key)}"
        if not resource.startswith("/"):
            resource = "/" + resource
        amz_date = now.astimezone(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        date_stamp = amz_date[:8]
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        query = {
            "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
            "X-Amz-Credential": f"{self.access_key}/{scope}",
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": str(self.expires_seconds),
            "X-Amz-SignedHeaders": "host",
        }
        canonical_query = "&".join(
            f"{_encode(name)}={_encode(value)}" for name, value in sorted(query.items())
        )
        canonical_headers = f"host:{host}\n"
        canonical_request = "\n".join(
            [
                method,
                resource,
                canonical_query,
                canonical_headers,
                "host",
                "UNSIGNED-PAYLOAD",
            ]
        )
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        date_key = hmac.new(
            ("AWS4" + self.secret_key).encode("utf-8"),
            date_stamp.encode("utf-8"),
            hashlib.sha256,
        ).digest()
        region_key = hmac.new(
            date_key, self.region.encode("utf-8"), hashlib.sha256
        ).digest()
        service_key = hmac.new(region_key, b"s3", hashlib.sha256).digest()
        signing_key = hmac.new(service_key, b"aws4_request", hashlib.sha256).digest()
        signature = hmac.new(
            signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        return (
            f"{self.scheme}://{host}{resource}?{canonical_query}"
            f"&X-Amz-Signature={signature}"
        )

    def presign_put(self, key: str, now: _dt.datetime | None = None) -> str:
        return self._sign("PUT", key, now or _dt.datetime.now(_dt.timezone.utc))

    def presign_get(self, key: str, now: _dt.datetime | None = None) -> str:
        return self._sign("GET", key, now or _dt.datetime.now(_dt.timezone.utc))

    def public_status(self) -> dict[str, Any]:
        return {
            "configured": True,
            "endpoint": self.endpoint,
            "bucket": self.bucket,
            "region": self.region,
            "prefix": self.prefix,
            "path_style": self.path_style,
            "expires_seconds": self.expires_seconds,
            "max_bytes": self.max_bytes,
            "insecure_http": self.scheme != "https",
        }
