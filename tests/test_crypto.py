import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tethergate.crypto import (
    ca_fingerprint,
    ensure_server_cert,
    load_master_key,
    load_or_create_ca,
    make_server_context,
    new_enrollment_token,
    renew_client_cert,
    sign_client_csr,
    spki_pin,
    token_hash,
    valid_token_format,
)


def test_master_key_is_stable_and_32_bytes(tmp_path):
    first = load_master_key(tmp_path)
    second = load_master_key(tmp_path)
    assert first == second
    assert len(first) == 32
    assert (tmp_path / "secrets" / "master.key").stat().st_mode & 0o777 == 0o600


def test_ca_and_server_cert_are_created_and_encrypted(tmp_path):
    master = load_master_key(tmp_path)
    ca, ca_key = load_or_create_ca(tmp_path, master)
    assert isinstance(ca, x509.Certificate)
    assert ca_key is not None
    key_bytes = (tmp_path / "ca" / "ca.key").read_bytes()
    assert b"ENCRYPTED" in key_bytes
    assert ca_fingerprint(ca) == ca_fingerprint(ca)
    ca_aki = ca.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    assert ca_aki.key_identifier == ca_ski.digest

    cert_path, key_path, regenerated = ensure_server_cert(
        tmp_path, ca, ca_key, master, ["127.0.0.1", "localhost"], "server"
    )
    assert regenerated is True
    assert cert_path.exists() and key_path.exists()
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "127.0.0.1" in {str(ip) for ip in sans.get_values_for_type(x509.IPAddress)}
    assert "localhost" in sans.get_values_for_type(x509.DNSName)
    assert cert.not_valid_after_utc > datetime.now(timezone.utc)
    assert spki_pin(cert).startswith("sha256//")
    server_aki = cert.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier
    ).value
    assert server_aki.key_identifier == ca_ski.digest

    same_path, _, regenerated_again = ensure_server_cert(
        tmp_path, ca, ca_key, master, ["127.0.0.1"], "server"
    )
    assert regenerated_again is False
    assert same_path == cert_path


def test_client_csr_signing_and_mtls_context(tmp_path):
    master = load_master_key(tmp_path)
    ca, ca_key = load_or_create_ca(tmp_path, master)
    cert_path, key_path, _ = ensure_server_cert(
        tmp_path, ca, ca_key, master, ["127.0.0.1"], "server"
    )
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "n")])
        )
        .sign(key, hashes.SHA256())
    )
    node_id = "11111111-1111-4111-8111-111111111111"
    pem, fingerprint, serial = sign_client_csr(
        ca,
        ca_key,
        csr.public_bytes(serialization.Encoding.PEM).decode(),
        node_id,
        "node-one",
    )
    assert pem.startswith("-----BEGIN CERTIFICATE-----")
    assert len(fingerprint) == 64
    assert serial
    client = x509.load_pem_x509_certificate(pem.encode())
    assert client.issuer == ca.subject
    eku = client.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in eku
    client_aki = client.extensions.get_extension_for_class(
        x509.AuthorityKeyIdentifier
    ).value
    ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    assert client_aki.key_identifier == ca_ski.digest

    context = make_server_context(
        cert_path,
        key_path,
        master,
        tmp_path / "ca" / "ca.crt",
        require_client_cert=True,
    )
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2


def test_tokens_are_hashed_and_formatted():
    token = new_enrollment_token()
    assert valid_token_format(token)
    assert len(token) >= 40
    assert token_hash(token) != token
    assert len(token_hash(token)) == 64
    assert not valid_token_format("short")


def test_client_certificate_renewal_keeps_the_public_key(tmp_path):
    master = load_master_key(tmp_path)
    ca, ca_key = load_or_create_ca(tmp_path, master)
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "n")])
        )
        .sign(key, hashes.SHA256())
    )
    node_id = "22222222-2222-4222-8222-222222222222"
    old_pem, _, _ = sign_client_csr(
        ca,
        ca_key,
        csr.public_bytes(serialization.Encoding.PEM).decode(),
        node_id,
        "renew-node",
    )
    old_cert = x509.load_pem_x509_certificate(old_pem.encode())
    new_pem, fingerprint, serial, expires = renew_client_cert(
        ca,
        ca_key,
        old_cert.public_key(),
        node_id,
        "renew-node",
    )
    new_cert = x509.load_pem_x509_certificate(new_pem.encode())
    assert len(fingerprint) == 64
    assert serial
    assert expires >= int(old_cert.not_valid_after_utc.timestamp())
    assert new_cert.public_key().public_numbers() == key.public_key().public_numbers()
    eku = new_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in eku
