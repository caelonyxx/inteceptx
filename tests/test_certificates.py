import pytest
from cryptography import x509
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
    assert leaf.extensions.get_extension_for_class(
        x509.BasicConstraints
    ).value.ca is False
    leaf_usage = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    assert leaf_usage.digital_signature is True
    assert leaf_usage.key_encipherment is True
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


def test_ca_and_leaf_include_subject_and_authority_key_identifiers(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    ca_path = authority.create(PASSWORD)
    issued = authority.issue_host_certificate("example.com", PASSWORD)

    ca = x509.load_pem_x509_certificate(ca_path.read_bytes())
    leaf = x509.load_pem_x509_certificate(issued.certificate_path.read_bytes())

    ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    ca_aki = ca.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    leaf_ski = leaf.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    leaf_aki = leaf.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value

    assert ca_ski.digest == x509.SubjectKeyIdentifier.from_public_key(ca.public_key()).digest
    assert ca_aki.key_identifier == ca_ski.digest
    assert leaf_ski.digest == x509.SubjectKeyIdentifier.from_public_key(leaf.public_key()).digest
    assert leaf_aki.key_identifier == ca_ski.digest



def test_valid_leaf_certificate_is_reused_without_new_rsa_key_generation(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric import rsa

    authority = CertificateAuthority(tmp_path / "ca")
    authority.create(PASSWORD)
    first = authority.issue_host_certificate("cache.example", PASSWORD)

    def unexpected_key_generation(*args, **kwargs):
        raise AssertionError("valid cached leaf should not generate a new key")

    monkeypatch.setattr(rsa, "generate_private_key", unexpected_key_generation)
    second = authority.issue_host_certificate("cache.example", PASSWORD)
    assert second == first


def test_mismatched_ca_certificate_and_key_are_rejected(tmp_path):
    authority = CertificateAuthority(tmp_path / "ca")
    authority.create(PASSWORD)
    other = CertificateAuthority(tmp_path / "other-ca")
    other.create(PASSWORD)
    authority.private_key_path.write_bytes(other.private_key_path.read_bytes())

    with pytest.raises(ValueError, match="do not match"):
        authority.issue_host_certificate("example.test", PASSWORD)
