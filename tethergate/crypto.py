"""PKI, token hashing, and at-rest encryption.

Only the server imports this module. Node agents use the standard library plus
the ``openssl`` CLI, so the node install stays dependency-free.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import ipaddress
import os
import re
import secrets
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_VALIDITY_DAYS = 3650
SERVER_VALIDITY_DAYS = 825
CLIENT_VALIDITY_DAYS = 180
CLIENT_RENEWAL_DAYS = 30
_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_DNS_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


class CryptoError(RuntimeError):
    pass


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value.encode("ascii"))


def _utcnow() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        path.chmod(0o700)
    except OSError:
        pass


def _write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
        os.chmod(path, mode)
    finally:
        if tmp.exists():
            tmp.unlink(missing_ok=True)


def load_master_key(data_dir: Path, env_value: str | None = None) -> bytes:
    """Return a 32-byte master key.

    ``TETHER_MASTER_KEY`` (base64url, 32 bytes) takes precedence and is not
    written to disk. Otherwise a key is created under ``<data>/secrets`` with
    mode 0600. Keep a backup: without it the CA key and audit log are unreadable.
    """
    if env_value:
        try:
            raw = b64d(env_value.strip())
        except Exception as exc:  # noqa: BLE001 - normalized to a config error
            raise CryptoError("TETHER_MASTER_KEY is not valid base64url") from exc
        if len(raw) != 32:
            raise CryptoError("TETHER_MASTER_KEY must decode to exactly 32 bytes")
        return raw

    secrets_dir = data_dir / "secrets"
    _ensure_private_dir(secrets_dir)
    path = secrets_dir / "master.key"
    if path.exists():
        try:
            raw = b64d(path.read_text(encoding="ascii").strip())
        except Exception as exc:  # noqa: BLE001
            raise CryptoError(f"cannot read master key {path}") from exc
        if len(raw) != 32:
            raise CryptoError(f"master key {path} is corrupt")
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return raw

    raw = secrets.token_bytes(32)
    _write_private(path, (b64e(raw) + "\n").encode("ascii"))
    return raw


def _key_password(master_key: bytes) -> bytes:
    return b64e(master_key).encode("ascii")


def derive_fernet(master_key: bytes, info: str) -> Fernet:
    key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info.encode("utf-8"),
    ).derive(master_key)
    return Fernet(b64e(key))


def encrypt_text(fernet: Fernet, text: str) -> str:
    return fernet.encrypt(text.encode("utf-8")).decode("ascii")


def decrypt_text(fernet: Fernet, token: str) -> str:
    try:
        return fernet.decrypt(token.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise CryptoError("encrypted payload cannot be decrypted") from exc


def load_or_create_ca(
    data_dir: Path, master_key: bytes
) -> tuple[x509.Certificate, object]:
    ca_dir = data_dir / "ca"
    _ensure_private_dir(ca_dir)
    cert_path = ca_dir / "ca.crt"
    key_path = ca_dir / "ca.key"
    if cert_path.exists() != key_path.exists():
        raise CryptoError(
            f"CA is incomplete under {ca_dir}; restore both ca.crt and ca.key "
            "or start fresh with a new data directory"
        )
    if cert_path.exists():
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        try:
            cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
        except x509.ExtensionNotFound as exc:
            raise CryptoError(
                "CA certificate is missing Authority Key Identifier; data from a "
                "pre-release build cannot satisfy strict X.509 clients. Create a new "
                "data directory and re-enroll nodes."
            ) from exc
        try:
            key = serialization.load_pem_private_key(
                key_path.read_bytes(), password=_key_password(master_key)
            )
        except (ValueError, TypeError) as exc:
            raise CryptoError(
                "CA key cannot be decrypted; wrong TETHER_MASTER_KEY?"
            ) from exc
        return cert, key

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "tethergate"),
            x509.NameAttribute(NameOID.COMMON_NAME, "tethergate local CA"),
        ]
    )
    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=CA_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    _write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(_key_password(master_key)),
        ),
    )
    _write_private(cert_path, cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
    return cert, key


def ca_fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def spki_pin(cert: x509.Certificate) -> str:
    """Return the curl-compatible SPKI pin string."""
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "sha256//" + base64.b64encode(hashlib.sha256(spki).digest()).decode("ascii")


def _san_values(cert: x509.Certificate) -> set[tuple[str, str]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound:
        return set()
    values: set[tuple[str, str]] = set()
    for name in ext.value.get_values_for_type(x509.DNSName):
        values.add(("dns", name.lower()))
    for address in ext.value.get_values_for_type(x509.IPAddress):
        values.add(("ip", str(address)))
    return values


def _required_sans(sans: list[str]) -> set[tuple[str, str]]:
    required: set[tuple[str, str]] = set()
    for raw in sans:
        value = raw.strip()
        if not value:
            continue
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            if not _DNS_RE.match(value):
                raise CryptoError(f"invalid SAN {value!r}")
            required.add(("dns", value.lower()))
        else:
            required.add(("ip", str(ip)))
    if not required:
        raise CryptoError("server certificate requires at least one SAN")
    return required


def _server_san_entries(sans: list[str]) -> list[x509.GeneralName]:
    entries: list[x509.GeneralName] = []
    for kind, value in sorted(_required_sans(sans)):
        entries.append(
            x509.IPAddress(ipaddress.ip_address(value))
            if kind == "ip"
            else x509.DNSName(value)
        )
    return entries


def ensure_server_cert(
    data_dir: Path,
    ca_cert: x509.Certificate,
    ca_key,
    master_key: bytes,
    sans: list[str],
    common_name: str,
) -> tuple[Path, Path, bool]:
    """Ensure a CA-signed server certificate covers every required SAN.

    Returns (cert_path, key_path, regenerated). Regenerating the leaf does not
    invalidate enrolled nodes because they trust the CA, not the leaf.
    """
    tls_dir = data_dir / "tls"
    _ensure_private_dir(tls_dir)
    cert_path = tls_dir / "server.crt"
    key_path = tls_dir / "server.key"
    required = _required_sans(sans)
    if cert_path.exists() and key_path.exists():
        try:
            existing = x509.load_pem_x509_certificate(cert_path.read_bytes())
            has_sans = required.issubset(_san_values(existing))
            not_expiring = existing.not_valid_after_utc > _utcnow() + _dt.timedelta(
                days=7
            )
            issued_by_ca = existing.issuer == ca_cert.subject
            try:
                existing.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
                has_aki = True
            except x509.ExtensionNotFound:
                has_aki = False
            if has_sans and not_expiring and issued_by_ca and has_aki:
                return cert_path, key_path, False
        except ValueError:
            pass

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "tethergate"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    now = _utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=SERVER_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(_server_san_entries(sans)), critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _write_private(
        key_path,
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(_key_password(master_key)),
        ),
    )
    _write_private(cert_path, cert.public_bytes(serialization.Encoding.PEM), mode=0o644)
    return cert_path, key_path, True


def sign_client_csr(
    ca_cert: x509.Certificate,
    ca_key,
    csr_pem: str,
    node_id: str,
    node_name: str,
) -> tuple[str, str, str]:
    """Validate and sign a node CSR.

    Returns (certificate_pem, sha256_fingerprint_hex, serial_hex). The CSR
    subject is deliberately ignored; identity comes from the server-issued
    node id and the enrollment token binding.
    """
    if not _NODE_NAME_RE.match(node_name):
        raise CryptoError("invalid node name")
    if not re.match(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", node_id
    ):
        raise CryptoError("invalid node id")
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise CryptoError("invalid CSR PEM") from exc
    try:
        valid_signature = csr.is_signature_valid
    except Exception as exc:  # noqa: BLE001 - cryptography variation
        raise CryptoError("cannot verify CSR signature") from exc
    if not valid_signature:
        raise CryptoError("CSR signature is invalid")

    public_key = csr.public_key()
    key_encipherment = False
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name != "secp256r1":
            raise CryptoError("only P-256 client keys are accepted")
    elif isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < 2048:
            raise CryptoError("RSA client keys must be at least 2048 bits")
        key_encipherment = True
    else:
        raise CryptoError("unsupported client key type")

    now = _utcnow()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "tethergate node"),
            x509.NameAttribute(NameOID.COMMON_NAME, node_id),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=CLIENT_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=key_encipherment,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(f"{node_id}.node.tethergate"),
                    x509.DNSName(node_name),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    fingerprint = hashlib.sha256(der).hexdigest()
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        fingerprint,
        format(cert.serial_number, "x"),
    )


def client_certificate_expiry(certificate_pem: str) -> int:
    try:
        cert = x509.load_pem_x509_certificate(certificate_pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise CryptoError("invalid client certificate PEM") from exc
    return int(cert.not_valid_after_utc.timestamp())


def renew_client_cert(
    ca_cert: x509.Certificate,
    ca_key,
    public_key,
    node_id: str,
    node_name: str,
) -> tuple[str, str, str, int]:
    """Issue a fresh client certificate for an already-authenticated key."""
    if not _NODE_NAME_RE.match(node_name):
        raise CryptoError("invalid node name")
    if not re.match(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", node_id
    ):
        raise CryptoError("invalid node id")
    key_encipherment = False
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        if public_key.curve.name != "secp256r1":
            raise CryptoError("only P-256 client keys are accepted")
    elif isinstance(public_key, rsa.RSAPublicKey):
        if public_key.key_size < 2048:
            raise CryptoError("RSA client keys must be at least 2048 bits")
        key_encipherment = True
    else:
        raise CryptoError("unsupported client key type")

    now = _utcnow()
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "tethergate node"),
            x509.NameAttribute(NameOID.COMMON_NAME, node_id),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=CLIENT_VALIDITY_DAYS))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=key_encipherment,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName(f"{node_id}.node.tethergate"),
                    x509.DNSName(node_name),
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        hashlib.sha256(der).hexdigest(),
        format(cert.serial_number, "x"),
        int(cert.not_valid_after_utc.timestamp()),
    )


def make_server_context(
    cert_path: Path,
    key_path: Path,
    master_key: bytes,
    ca_cert_path: Path | None = None,
    require_client_cert: bool = False,
) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.options |= ssl.OP_NO_COMPRESSION
    if hasattr(ssl, "OP_NO_RENEGOTIATION"):
        context.options |= ssl.OP_NO_RENEGOTIATION
    context.load_cert_chain(
        cert_path, key_path, password=_key_password(master_key).decode()
    )
    if require_client_cert:
        if ca_cert_path is None:
            raise CryptoError("client-cert mode requires a CA file")
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(ca_cert_path))
    else:
        context.verify_mode = ssl.CERT_NONE
    return context


def new_enrollment_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def valid_token_format(token: str) -> bool:
    if not token or len(token) > 128:
        return False
    return bool(re.match(r"^[A-Za-z0-9_-]{20,128}$", token))


def validate_node_name(name: str) -> str:
    name = (name or "").strip()
    if not _NODE_NAME_RE.match(name):
        raise CryptoError(
            "node name must be 1-64 chars: letters, digits, dot, underscore, hyphen"
        )
    return name
