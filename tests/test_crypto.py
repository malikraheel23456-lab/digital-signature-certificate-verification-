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
