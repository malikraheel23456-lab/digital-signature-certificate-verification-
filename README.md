# Digital Signature and Certificate Verification System — Updated Classroom Version

## What changed
- Admin-managed employee public-key registry.
- Verification uses the public key registered for the selected employee, rather than trusting a JSON file uploaded by the verifier.
- Key status can be ACTIVE or REVOKED.
- Three approval records can be created by active registered employees; roles are labels and do not enforce a fixed Manager → HR → VC order.
- PDF report includes signer, role, registered-key trust, approval summary and any supplied X.509 checks.
- Existing RSA-2048, RSA-PSS and SHA-256 signing/verification are retained.

## X.509 certificate checks
- `certificate_utils.py` parses PEM/DER X.509 certificates.
- It checks the certificate validity window and whether its public key matches the selected employee's registered public key.
- If a trusted self-signed root CA certificate is supplied, it verifies a direct leaf-to-root issuer signature and CA BasicConstraints.
- If a matching CRL is supplied with the CA certificate, it verifies the CRL signature/freshness and checks the certificate serial number.
- Missing CA/CRL inputs are reported as `NOT CHECKED`; without issuer validation or CRL revocation checking, the overall certificate result remains `INCOMPLETE`, never a full pass.

## Important limitation
This is still an educational prototype. SQLite is used for demonstration; Streamlit-hosted local files may not be persistent across restarts/redeployments. It is not a production PKI, certificate authority, identity proofing service, or legally binding approval system. Certificate validation currently supports a direct issuer/root only; it does not build multi-level certificate paths or perform online OCSP checks. The admin must verify employee identity outside the app before registering a key. For real use, use managed authentication, a persistent protected database, encrypted/offline private-key custody, audit controls and an organizational CA/PKI.

## Install (Windows)
```powershell
py -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Configure Admin password locally
Create `.streamlit/secrets.toml`:
```toml
ADMIN_PASSWORD = "replace-with-a-long-private-password"
```
Do not upload `secrets.toml` to GitHub. It is included in `.gitignore` in a normal deployment; if not, add it before pushing.

For Streamlit Community Cloud, open App settings → Secrets and add the same TOML setting there.

## Run
```powershell
streamlit run app.py
```

## Workflow
1. Each employee generates an RSA key pair.
2. Employee keeps `private_key.pem` secret and gives only `public_key.pem` to Admin.
3. Admin checks the person's identity separately, then registers their public key and role in Admin Key Registry.
4. Signer signs the document using their private key.
5. Verifier selects the claimed signer and uploads the document plus `.sig`. The app checks the signature using the registered public key.
6. For staged approval, upload the same unchanged document in Approval Workflow. Each approval must use a private key matching the selected active employee's registered public key. The app currently allows any active registered employee at each stage.
7. Any document edit changes its hash and invalidates signatures made over the original bytes.

## Tests
```powershell
pytest -v
```

## Files
- `app.py`: Streamlit interface and workflows.
- `database.py`: SQLite employee registry, approvals and activity history.
- `crypto_utils.py`: RSA key generation, RSA-PSS signing, verification and fingerprints.\n- `certificate_utils.py`: X.509 validity, key-match, direct issuer/root and optional CRL checks.
- `reports.py`: PDF report.
- `tests/test_crypto.py`: core RSA signing, verification, trust and document-hash tests.
- `tests/test_certificate.py`: X.509 certificate validity, registered-key matching and issuer-validation tests.
