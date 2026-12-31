import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from interceptx.core.certificates import CertificateAuthority

PASSWORD = "local-test-password-2027"


def test_create_ca_and_issue_dns_certificate(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    ca_path = authority.create(PASSWORD)
    issued = authority.issue_host_certificate("Example.COM", PASSWORD)

    ca = x509.load_pem_x509_certificate(ca_path.read_bytes())
    leaf = x509.load_pem_x509_certificate(issued.certificate_path.read_bytes())
    ca.public_key().verify(
        leaf.signature,
        leaf.tbs_certificate_bytes,
        leaf.signature_algorithm_parameters,
        leaf.signature_hash_algorithm,
    )

    assert issued.host == "example.com"
    assert leaf.issuer == ca.subject
    assert leaf.extensions.get_extension_for_class(
        x509.ExtendedKeyUsage
    ).value == x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH])
    assert authority.private_key_path.stat().st_mode & 0o077 == 0
    assert issued.private_key_path.stat().st_mode & 0o077 == 0


def test_issue_ip_certificate_uses_ip_subject_alternative_name(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    authority.create(PASSWORD)
    issued = authority.issue_host_certificate("127.0.0.1", PASSWORD)
    leaf = x509.load_pem_x509_certificate(issued.certificate_path.read_bytes())
    names = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.IPAddress)[0].compressed == "127.0.0.1"


def test_ca_refuses_overwrite(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    authority.create(PASSWORD)
    with pytest.raises(FileExistsError):
        authority.create(PASSWORD)


def test_wrong_password_is_rejected(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    authority.create(PASSWORD)
    with pytest.raises(ValueError):
        authority.issue_host_certificate("localhost", "incorrect-password")


@pytest.mark.parametrize("host", ["", " bad.example", "../bad", "bad..example", "-bad.example"])
def test_invalid_host_is_rejected(tmp_path, host):
    authority = CertificateAuthority(tmp_path / "ca")
    authority.create(PASSWORD)
    with pytest.raises(ValueError, match="host|hostname"):
        authority.issue_host_certificate(host, PASSWORD)


def test_short_password_is_rejected(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    with pytest.raises(ValueError, match="12 characters"):
        authority.create("short")
