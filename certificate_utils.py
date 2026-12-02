"""Educational X.509 certificate validation helpers."""
from __future__ import annotations
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, padding
from cryptography.exceptions import InvalidSignature


def _load_certificate(data: bytes) -> x509.Certificate:
    if not data:
        raise ValueError("Certificate file is empty.")
    try:
        return x509.load_pem_x509_certificate(data)
    except ValueError:
        try:
            return x509.load_der_x509_certificate(data)
        except ValueError as exc:
            raise ValueError("Certificate must be valid PEM or DER X.509 data.") from exc


def _public_key_bytes(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _verify_signed_object_signature(signed_object, issuer_public_key) -> None:
    signature = signed_object.signature
    payload = (signed_object.tbs_certificate_bytes if hasattr(
        signed_object, "tbs_certificate_bytes"
    ) else signed_object.tbs_certlist_bytes)
    algorithm = signed_object.signature_hash_algorithm
    if isinstance(issuer_public_key, rsa.RSAPublicKey):
        params = getattr(signed_object, "signature_algorithm_parameters", None)
        issuer_public_key.verify(signature, payload, params or padding.PKCS1v15(), algorithm)
    elif isinstance(issuer_public_key, ec.EllipticCurvePublicKey):
        issuer_public_key.verify(signature, payload, ec.ECDSA(algorithm))
    elif isinstance(issuer_public_key, dsa.DSAPublicKey):
        issuer_public_key.verify(signature, payload, algorithm)
    else:
        issuer_public_key.verify(signature, payload)


def validate_x509_certificate(certificate_bytes: bytes,
                              registered_public_key_pem: bytes,
                              ca_certificate_bytes: bytes | None = None,
                              crl_bytes: bytes | None = None) -> dict:
    """Check validity, registered-key match, optional direct root and optional CRL."""
    cert = _load_certificate(certificate_bytes)
    now = datetime.now(timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_before is None:
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)

    cert_public = _public_key_bytes(cert.public_key())
    registered_public = serialization.load_pem_public_key(registered_public_key_pem)
    key_matches = cert_public == _public_key_bytes(registered_public)
    checks = {
        "certificate_subject": cert.subject.rfc4514_string() or "(empty subject)",
        "certificate_issuer": cert.issuer.rfc4514_string() or "(empty issuer)",
        "serial_number": format(cert.serial_number, "X"),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "time_status": "VALID" if not_before <= now <= not_after else "INVALID",
        "registered_key_status": "MATCH" if key_matches else "MISMATCH",
        "issuer_status": "NOT CHECKED",
        "revocation_status": "NOT CHECKED",
        "certificate_fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }

    if ca_certificate_bytes:
        try:
            ca = _load_certificate(ca_certificate_bytes)
            if cert.issuer != ca.subject:
                raise ValueError("Uploaded CA is not the certificate's direct issuer.")
            _verify_signed_object_signature(cert, ca.public_key())
            if ca.subject != ca.issuer:
                raise ValueError("Provide a self-issued root CA certificate.")
            _verify_signed_object_signature(ca, ca.public_key())
            ca_not_before = getattr(ca, "not_valid_before_utc", None)
            ca_not_after = getattr(ca, "not_valid_after_utc", None)
            if ca_not_before is None:
                ca_not_before = ca.not_valid_before.replace(tzinfo=timezone.utc)
            if ca_not_after is None:
                ca_not_after = ca.not_valid_after.replace(tzinfo=timezone.utc)
            if not ca_not_before <= datetime.now(timezone.utc) <= ca_not_after:
                raise ValueError("The supplied root CA certificate is outside its validity period.")
            constraints = ca.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not constraints.ca:
                raise ValueError("Issuer certificate is not marked as a CA.")
            checks["issuer_status"] = "VALID"
        except (ValueError, InvalidSignature, x509.ExtensionNotFound) as exc:
            checks["issuer_status"] = "INVALID"
            checks["issuer_message"] = str(exc)

    if crl_bytes:
        try:
            try:
                crl = x509.load_pem_x509_crl(crl_bytes)
            except ValueError:
                crl = x509.load_der_x509_crl(crl_bytes)
            if crl.issuer != cert.issuer:
                raise ValueError("CRL issuer does not match the certificate issuer.")
            if not ca_certificate_bytes:
                raise ValueError("Upload the issuer CA certificate to authenticate the CRL.")
            ca = _load_certificate(ca_certificate_bytes)
            _verify_signed_object_signature(crl, ca.public_key())
            crl_now = datetime.now(timezone.utc)
            crl_last = getattr(crl, "last_update_utc", None)
            crl_next = getattr(crl, "next_update_utc", None)
            if crl_last is None:
                crl_last = crl.last_update.replace(tzinfo=timezone.utc)
            if crl_next is None and crl.next_update is not None:
                crl_next = crl.next_update.replace(tzinfo=timezone.utc)
            if crl_last > crl_now or (crl_next is not None and crl_now > crl_next):
                raise ValueError("CRL is not currently valid (not yet active or expired).")
            revoked = crl.get_revoked_certificate_by_serial_number(cert.serial_number)
            checks["revocation_status"] = "REVOKED" if revoked else "NOT REVOKED"
        except (ValueError, InvalidSignature) as exc:
            checks["revocation_status"] = "INVALID CRL"
            checks["revocation_message"] = str(exc)

    core_checks_pass = (
        checks["time_status"] == "VALID"
        and checks["registered_key_status"] == "MATCH"
        and checks["issuer_status"] == "VALID"
    )
    if not core_checks_pass or checks["revocation_status"] in ("REVOKED", "INVALID CRL"):
        checks["overall_status"] = "FAIL"
    elif checks["revocation_status"] == "NOT CHECKED":
        checks["overall_status"] = "INCOMPLETE"
    else:
        checks["overall_status"] = "PASS"
    checks["limitations"] = (
        "Direct issuer/root check only; multi-level path building and OCSP are not implemented. "
        "Revocation is checked only when a matching CRL is uploaded."
    )
    return checks
