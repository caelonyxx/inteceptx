"""Explicitly managed local certificate authority for authorized TLS testing.

The CA is never installed into a system trust store by this module. Private keys
are encrypted at rest and written with restrictive permissions where supported.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


@dataclass(frozen=True, slots=True)
class IssuedCertificate:
    """Paths and identity for a generated leaf certificate."""

    host: str
    certificate_path: Path
    private_key_path: Path


class CertificateAuthority:
    """Create and use an encrypted, user-local testing CA."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self._issue_lock = threading.Lock()

    @property
    def certificate_path(self) -> Path:
        return self.directory / "ca-cert.pem"

    @property
    def private_key_path(self) -> Path:
        return self.directory / "ca-key.pem"

    def create(self, password: str) -> Path:
        """Create a new CA; refuse to overwrite an existing CA."""
        self._validate_password(password)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        try:
            self.directory.chmod(0o700)
        except OSError:
            pass
        if self.certificate_path.exists() or self.private_key_path.exists():
            raise FileExistsError("A CA already exists in this directory")

        key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "InterceptX Local Testing"),
                x509.NameAttribute(NameOID.COMMON_NAME, "InterceptX Testing CA"),
            ]
        )
        now = datetime.now(timezone.utc)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        self._write_private(self.private_key_path, key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password.encode("utf-8")),
        ))
        try:
            self._write_private(
                self.certificate_path,
                certificate.public_bytes(serialization.Encoding.PEM),
            )
        except Exception:
            self.private_key_path.unlink(missing_ok=True)
            raise
        return self.certificate_path

    def issue_host_certificate(
        self, host: str, password: str, validity_days: int = 30
    ) -> IssuedCertificate:
        """Reuse a valid leaf certificate or issue one safely."""
        with self._issue_lock:
            return self._issue(host, password, validity_days)

    def _issue(self, host: str, password: str, validity_days: int) -> IssuedCertificate:
        """Issue a server certificate for one validated DNS name or IP address."""
        self._validate_password(password)
        if type(validity_days) is not int or not 1 <= validity_days <= 397:
            raise ValueError("validity_days must be between 1 and 397")
        normalized, san = self._normalize_host(host)
        ca_certificate = x509.load_pem_x509_certificate(self.certificate_path.read_bytes())
        ca_key = serialization.load_pem_private_key(
            self.private_key_path.read_bytes(), password=password.encode("utf-8")
        )
        if not isinstance(ca_key, rsa.RSAPrivateKey):
            raise ValueError("Unsupported CA private key type")
        if ca_key.public_key().public_numbers() != ca_certificate.public_key().public_numbers():
            raise ValueError("CA certificate and private key do not match")

        now = datetime.now(timezone.utc)
        try:
            ca_constraints = ca_certificate.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            ca_usage = ca_certificate.extensions.get_extension_for_class(
                x509.KeyUsage
            ).value
            if (
                not ca_constraints.ca
                or not ca_usage.key_cert_sign
                or not ca_certificate.not_valid_before_utc <= now
                or not now < ca_certificate.not_valid_after_utc
            ):
                raise ValueError("Configured certificate is not a currently valid signing CA")
        except x509.ExtensionNotFound as exc:
            raise ValueError("Configured certificate lacks CA constraints or key usage") from exc

        fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:24]
        certificate_path = self.directory / f"host-{fingerprint}.pem"
        private_key_path = self.directory / f"host-{fingerprint}-key.pem"

        # Validate the cache before doing expensive RSA key generation/signing.
        try:
            old = x509.load_pem_x509_certificate(certificate_path.read_bytes())
            old_key = serialization.load_pem_private_key(
                private_key_path.read_bytes(), password=password.encode("utf-8")
            )
            old.verify_directly_issued_by(ca_certificate)
            names = old.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            constraints = old.extensions.get_extension_for_class(
                x509.BasicConstraints
            ).value
            extended_usage = old.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage
            ).value
            key_usage = old.extensions.get_extension_for_class(x509.KeyUsage).value
            old_now = datetime.now(timezone.utc)
            if (
                list(names) == [san]
                and old.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == normalized
                and constraints.ca is False
                and ExtendedKeyUsageOID.SERVER_AUTH in extended_usage
                and key_usage.digital_signature
                and key_usage.key_encipherment
                and old.not_valid_before_utc <= old_now
                and old_now < old.not_valid_after_utc - timedelta(days=1)
                and old.public_key().public_numbers() == old_key.public_key().public_numbers()
            ):
                return IssuedCertificate(normalized, certificate_path, private_key_path)
        except Exception:
            pass

        certificate_path.unlink(missing_ok=True)
        private_key_path.unlink(missing_ok=True)
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, normalized)])
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_certificate.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=validity_days))
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=True,
                    key_cert_sign=False,
                    crl_sign=False,
                    content_commitment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        self._write_private(
            private_key_path,
            leaf_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password.encode("utf-8")),
            ),
        )
        try:
            self._write_private(
                certificate_path, certificate.public_bytes(serialization.Encoding.PEM)
            )
        except Exception:
            private_key_path.unlink(missing_ok=True)
            raise
        return IssuedCertificate(normalized, certificate_path, private_key_path)

    @staticmethod
    def _normalize_host(host: str) -> tuple[str, x509.GeneralName]:
        if not isinstance(host, str) or not host or host != host.strip():
            raise ValueError("host must be a non-empty hostname or IP address")
        try:
            address = ipaddress.ip_address(host)
            return address.compressed, x509.IPAddress(address)
        except ValueError:
            try:
                normalized = host.rstrip(".").encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ValueError("Invalid internationalized hostname") from exc
            labels = normalized.split(".")
            if (
                len(normalized) > 253
                or any(not label or len(label) > 63 for label in labels)
                or any(
                    not (label[0].isalnum() and label[-1].isalnum())
                    or any(not (char.isalnum() or char == "-") for char in label)
                    for label in labels
                )
            ):
                raise ValueError("Invalid DNS hostname")
            return normalized, x509.DNSName(normalized)

    @staticmethod
    def _validate_password(password: str) -> None:
        if not isinstance(password, str) or len(password) < 12:
            raise ValueError("CA password must contain at least 12 characters")

    @staticmethod
    def _write_private(path: Path, data: bytes) -> None:
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite {path.name}")
        temporary = path.with_suffix(path.suffix + ".tmp")
        try:
            with temporary.open("xb") as stream:
                os.chmod(temporary, 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            temporary.replace(path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        finally:
            temporary.unlink(missing_ok=True)
