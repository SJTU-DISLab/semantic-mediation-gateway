from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Mapping

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .crypto import EthereumSigner


CA_COMMON_NAME = "intent-gateway-cloud-ca"


def write_cloud_identities(runtime: Path, role_ips: Mapping[str, str]) -> dict[str, object]:
    """Create run-scoped identities without placing any private material in artifacts."""

    identity_dir = runtime / "identities"
    identity_dir.mkdir(parents=True, exist_ok=True)
    roles = ("admin", "gateway-a", "gateway-b", "fep")
    ethereum: dict[str, dict[str, str]] = {}
    for role in roles:
        destination = identity_dir / f"{role}.ethereum-key"
        if destination.exists():
            private_key = destination.read_text(encoding="utf-8").strip()
            signer = EthereumSigner(private_key)
        else:
            signer = EthereumSigner()
            _private_write(destination, signer.private_key_hex + "\n")
        ethereum[role] = {"address": signer.address}

    postgres_password = identity_dir / "postgres.password"
    if not postgres_password.exists():
        _private_write(postgres_password, secrets.token_urlsafe(36) + "\n")

    ca_key_path = identity_dir / "ca.key.pem"
    ca_cert_path = identity_dir / "ca.cert.pem"
    if ca_key_path.exists() and ca_cert_path.exists():
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    else:
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CA_COMMON_NAME)])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=8))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True
            )
            .sign(ca_key, hashes.SHA256())
        )
        _private_write(
            ca_key_path,
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))

    certificate_specs = {
        "device-alpha": (True, False, None),
        "gateway-a-ingress": (False, True, role_ips.get("gateway-a")),
        "gateway-b-ingress": (False, True, role_ips.get("gateway-b")),
        "gateway-a": (True, False, role_ips.get("gateway-a")),
        "gateway-b": (True, False, role_ips.get("gateway-b")),
        "fep": (False, True, role_ips.get("service")),
    }
    fingerprints: dict[str, str] = {}
    for common_name, (client, server, address) in certificate_specs.items():
        key_path = identity_dir / f"{common_name}.key.pem"
        cert_path = identity_dir / f"{common_name}.cert.pem"
        if cert_path.exists() and key_path.exists():
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        else:
            cert, key = _issue_certificate(
                ca_key,
                ca_cert,
                common_name,
                client=client,
                server=server,
                ip_address=address,
            )
            _private_write(
                key_path,
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
            )
            cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        fingerprints[common_name] = "sha256:" + cert.fingerprint(hashes.SHA256()).hex()

    manifest: dict[str, object] = {
        "schema_version": "intent-gateway.cloud-identities.v1",
        "ca_common_name": CA_COMMON_NAME,
        "ca_fingerprint": "sha256:" + ca_cert.fingerprint(hashes.SHA256()).hex(),
        "certificates": dict(sorted(fingerprints.items())),
        "ethereum": ethereum,
    }
    (runtime / "identity-public.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_checksums(root: Path, files: Iterable[Path], destination: Path) -> None:
    lines = [f"{sha256_file(path)}  {path.relative_to(root).as_posix()}" for path in sorted(files)]
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _issue_certificate(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    common_name: str,
    *,
    client: bool,
    server: bool,
    ip_address: str | None,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    usages = []
    if client:
        usages.append(ExtendedKeyUsageOID.CLIENT_AUTH)
    if server:
        usages.append(ExtendedKeyUsageOID.SERVER_AUTH)
    alternatives: list[x509.GeneralName] = [x509.DNSName(common_name)]
    if ip_address:
        alternatives.append(x509.IPAddress(ipaddress.ip_address(ip_address)))
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage(usages), critical=True)
        .add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert, key


def _private_write(path: Path, value: str | bytes) -> None:
    encoded = value.encode("utf-8") if isinstance(value, str) else value
    path.write_bytes(encoded)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
