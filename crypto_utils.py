"""RSA-PSS/SHA-256 signing and verification utilities."""
from __future__ import annotations
import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def generate_key_pair(owner_name: str, key_size: int = 2048):
    if not owner_name or not owner_name.strip():
        raise ValueError("Owner name is required.")
    if key_size < 2048:
        raise ValueError("Use at least 2048 bits.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    public_key = private_key.public_key()
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    fingerprint = public_key_fingerprint(public_pem)
    record = {
        "schema_version": 1,
        "record_type": "CLASSROOM_TRUSTED_KEY_RECORD",
        "owner": owner_name.strip(),
        "key_id": fingerprint[:16].upper(),
        "fingerprint_sha256": fingerprint,
        "public_key_pem": public_pem.decode("utf-8"),
        "status": "ACTIVE",
        "issued_at_utc": datetime.now(timezone.utc).isoformat(),
        "trust_note": "Educational record only; not an X.509 certificate or proof of identity."
    }
    return private_pem, public_pem, json.dumps(record, indent=2).encode(), record


def load_private_key(pem_data: bytes):
    return serialization.load_pem_private_key(pem_data, password=None)


def load_public_key(pem_data: bytes):
    return serialization.load_pem_public_key(pem_data)


def public_key_fingerprint(public_key_pem: bytes) -> str:
    key = load_public_key(public_key_pem)
    der = key.public_bytes(serialization.Encoding.DER,
                           serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def document_sha256(document_bytes: bytes) -> str:
    return hashlib.sha256(document_bytes).hexdigest()


def sign_document(document_bytes: bytes, private_key_pem: bytes) -> bytes:
    private_key = load_private_key(private_key_pem)
    return private_key.sign(
        document_bytes,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )


def verify_signature(document_bytes: bytes, signature: bytes, public_key_pem: bytes) -> bool:
    public_key = load_public_key(public_key_pem)
    try:
        public_key.verify(
            signature, document_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except InvalidSignature:
        return False


def evaluate_registered_trust(uploaded_public_key_pem: bytes,
                              registered_public_key_pem: bytes | None,
                              employee_status: str | None = None) -> dict[str, Any]:
    """Trust is based on a key already registered in the app's server-side directory."""
    actual_fp = public_key_fingerprint(uploaded_public_key_pem)
    if not registered_public_key_pem:
        return {"trusted": False, "fingerprint": actual_fp,
                "message": "No public key is registered for this employee."}
    registered_fp = public_key_fingerprint(registered_public_key_pem)
    trusted = actual_fp == registered_fp and employee_status == "ACTIVE"
    if employee_status != "ACTIVE":
        message = "Employee key is revoked or inactive."
    elif actual_fp != registered_fp:
        message = "Uploaded key does not match the employee's registered key."
    else:
        message = "Public key matches the ACTIVE employee record."
    return {"trusted": trusted, "fingerprint": actual_fp, "message": message}


def evaluate_trust(public_key_pem: bytes, record_bytes: bytes | None) -> dict[str, Any]:
    """Legacy classroom JSON-record check retained for backwards compatibility."""
    actual_fp = public_key_fingerprint(public_key_pem)
    if not record_bytes:
        return {"trusted": None, "message": "No trust record supplied.",
                "fingerprint": actual_fp, "owner": None}
    try:
        record = json.loads(record_bytes.decode("utf-8"))
        recorded_pem = record["public_key_pem"].encode("utf-8")
        recorded_fp = public_key_fingerprint(recorded_pem)
        valid = (
            recorded_fp == record.get("fingerprint_sha256")
            and recorded_fp == actual_fp
            and record.get("status") == "ACTIVE"
            and record.get("record_type") == "CLASSROOM_TRUSTED_KEY_RECORD"
        )
        return {"trusted": valid, "message": "Legacy classroom record checked.",
                "fingerprint": actual_fp, "owner": record.get("owner")}
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return {"trusted": False, "message": "Trust record is malformed.",
                "fingerprint": actual_fp, "owner": None}
