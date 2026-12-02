import pytest
from crypto_utils import (
    generate_key_pair, sign_document, verify_signature,
    public_key_fingerprint, evaluate_registered_trust, document_sha256
)


@pytest.fixture
def signer():
    return generate_key_pair("Test University")


def test_valid_signature(signer):
    private_pem, public_pem, _, _ = signer
    message = b"Official university notice"
    assert verify_signature(message, sign_document(message, private_pem), public_pem)


def test_modified_document_is_rejected(signer):
    private_pem, public_pem, _, _ = signer
    signature = sign_document(b"Original document", private_pem)
    assert not verify_signature(b"Modified document", signature, public_pem)


def test_wrong_public_key_is_rejected(signer):
    private_pem, _, _, _ = signer
    _, wrong_public, _, _ = generate_key_pair("Different signer")
    assert not verify_signature(b"Document", sign_document(b"Document", private_pem), wrong_public)


def test_registered_employee_key_is_trusted(signer):
    _, public_pem, _, _ = signer
    result = evaluate_registered_trust(public_pem, public_pem, "ACTIVE")
    assert result["trusted"] is True


def test_unregistered_or_different_key_is_not_trusted(signer):
    _, public_pem, _, _ = signer
    _, other_public, _, _ = generate_key_pair("Other signer")
    result = evaluate_registered_trust(other_public, public_pem, "ACTIVE")
    assert result["trusted"] is False


def test_revoked_key_is_not_trusted(signer):
    _, public_pem, _, _ = signer
    result = evaluate_registered_trust(public_pem, public_pem, "REVOKED")
    assert result["trusted"] is False


def test_document_hash_changes_when_document_changes():
    assert document_sha256(b"notice A") != document_sha256(b"notice B")


def test_public_key_fingerprint_is_stable(signer):
    _, public_pem, _, _ = signer
    assert public_key_fingerprint(public_pem) == public_key_fingerprint(public_pem)


def test_x509_certificate_expiry_and_registered_key_match():
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from certificate_utils import validate_x509_certificate

    private_pem, public_pem, _, _ = generate_key_pair("Certificate Subject")
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Certificate Subject")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name).issuer_name(ca_name)
        .public_key(private_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    result = validate_x509_certificate(
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        public_pem,
        ca_cert.public_bytes(serialization.Encoding.PEM),
    )
    assert result["time_status"] == "VALID"
    assert result["registered_key_status"] == "MATCH"
    assert result["issuer_status"] == "VALID"
    assert result["overall_status"] == "INCOMPLETE"


def test_x509_certificate_rejects_wrong_registered_key():
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from certificate_utils import validate_x509_certificate

    private_pem, _, _, _ = generate_key_pair("Signer")
    _, wrong_public, _, _ = generate_key_pair("Different signer")
    signer_key = serialization.load_pem_private_key(private_pem, password=None)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Root")])
    ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256()))
    leaf = (x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Signer")]))
        .issuer_name(ca_name).public_key(signer_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=10))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256()))
    result = validate_x509_certificate(
        leaf.public_bytes(serialization.Encoding.PEM), wrong_public,
        ca_cert.public_bytes(serialization.Encoding.PEM))
    assert result["registered_key_status"] == "MISMATCH"
    assert result["overall_status"] == "FAIL"
