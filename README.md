# Digital Signature and Document Verification System

An academic Streamlit application demonstrating secure document signing, digital signature verification, employee public-key registration, approval records, and activity tracking using RSA-2048, RSA-PSS, SHA-256, and SQLite.

## Project Overview

This system demonstrates how digital signatures can be used to verify document integrity and check whether a signature corresponds to an employee's administrator-registered public key.

The application performs two separate checks:

- **Signature Validity:** Checks whether the uploaded document's signature is mathematically valid using the selected employee's public key.
- **Registered-Key Trust:** Checks whether the selected employee's public key is registered and has an ACTIVE status in the administrator-managed registry.

A mathematically valid signature does not independently prove a person's real-world identity. The administrator must verify the employee's identity outside the application before registering their public key.

## Main Features

- Admin-managed employee public-key registry.
- RSA-2048 public and private key generation.
- Employee key registration with name and designation.
- ACTIVE and REVOKED key status management.
- Digital document signing using RSA-PSS and SHA-256.
- Digital signature verification using registered public keys.
- Document integrity and tampering detection.
- Approval workflow supporting up to three approval records.
- Activity dashboard and history tracking.
- Downloadable PDF verification reports.
- CSV export of activity history.
- Interactive workflow demonstrating backend operations step by step.

## Cryptographic Algorithms

### 1. RSA-2048 — Asymmetric Cryptography

RSA is an asymmetric cryptographic algorithm that uses two mathematically related keys:

- **Private Key:** Used to create digital signatures. It must remain secret.
- **Public Key:** Used to verify digital signatures. It can be shared and registered in the system.

The application uses the Python `cryptography` library for RSA key generation and cryptographic operations. RSA mathematics is not implemented manually from scratch.

### 2. SHA-256 — Secure Hash Algorithm

SHA-256 is a cryptographic hash function that produces a 256-bit digest from document data.

The application uses SHA-256 for:
- Document hashing.
- Digital signature operations.
- Public-key fingerprint generation.
- Document integrity checking.

If the document is modified after signing, its hash changes with overwhelming probability, causing the original signature verification to fail.

**Note:** SHA-256 is hashing, not encryption.

### 3. RSA-PSS — Digital Signature Scheme

RSA-PSS is used to create and verify digital signatures.

The application uses:
- RSA-2048.
- RSA-PSS padding.
- MGF1 with SHA-256.
- Maximum PSS salt length.
- SHA-256 as the signature hash algorithm.

The private key creates the signature, while the corresponding public key verifies it.

Digital signatures provide integrity checking and evidence that the matching private key was used. They do not encrypt documents or provide confidentiality.

## Application Pages

| Page | Description |
|---|---|
| Dashboard | Displays system activity, signed documents, verification attempts, valid signatures, and registered employee keys. |
| Admin Key Registry | Allows the administrator to register employee public keys and manage their status. |
| Generate Keys | Generates an RSA-2048 public/private key pair and provides downloadable key files. |
| Sign Document | Allows an employee to upload a document and private key to create a digital signature. |
| Verify Document | Verifies the uploaded document and signature using the selected employee's registered public key. |
| Approval Workflow | Records up to three approval entries for the same document version. |
| Activity History | Displays recorded system activities and provides CSV export and history-clearing controls. |
| Workflow | Demonstrates the complete backend process, including key generation, registration, hashing, signing, verification, and approval. |

## Complete System Workflow

1. **Key Generation:** Each employee generates an RSA-2048 public/private key pair.
2. **Private Key Protection:** The employee keeps `private_key.pem` secret and provides only `public_key.pem` to the administrator.
3. **Employee Registration:** The administrator independently verifies the employee's identity and registers their public key, name, and designation in the Admin Key Registry.
4. **Document Signing:** The signer uploads the document and their private key. The application creates a digital signature using RSA-PSS and SHA-256.
5. **Signature Download:** The generated signature is provided as a `.sig` file.
6. **Document Verification:** The verifier selects the claimed signer and uploads the original document and its corresponding `.sig` file.
7. **Signature Validation:** The application verifies the signature using the employee's registered public key.
8. **Trust Verification:** The application checks whether the selected employee's registered public key is ACTIVE.
9. **Approval Process:** Up to three active registered employees can add approval records for the same unchanged document.
10. **Report Generation:** The application displays the verification result, records activity, and provides a downloadable PDF report.

## Understanding VALID and TRUSTED Results

The application displays two different verification outcomes.

### VALID

- The digital signature successfully verifies against the uploaded document.
- The selected public key matches the key used to create the signature.

### TRUSTED

- The selected employee's public key exists in the administrator-managed registry.
- The registered key has an ACTIVE status.

**Important:** A signature can be mathematically VALID without establishing the real-world identity of the signer. Trust depends on the administrator's external identity verification and correct public-key registration.

## Approval Workflow

The application supports up to three approval records for the same document version.

Each approval must use a private key that matches the selected active employee's registered public key.

**Current limitation:**
- The application does not enforce a fixed role sequence such as Manager → HR → VC.
- Employee designations are stored as labels.
- Any eligible active registered employee can be selected at an approval stage.

## Technology Stack

- Python
- Streamlit
- RSA-2048
- RSA-PSS
- SHA-256
- Python Cryptography Library
- SQLite
- Pandas
- Pytest
- PDF Report Generation

## Project Structure

```text
.
├── app.py                 # Streamlit interface and application workflows
├── crypto_utils.py        # RSA key generation, SHA-256, signing, verification and fingerprints
├── database.py            # SQLite employee registry, approvals and activity history
├── reports.py             # PDF verification report generation
├── requirements.txt       # Python dependencies
└── tests/
    └── test_crypto.py     # Cryptographic tests
```

## Installation (Windows)

### Step 1: Clone the Repository

```powershell
git clone https://github.com/malikraheel23456-lab/digital-signature-certificate-verification-.git
cd digital-signature-certificate-verification-
```

### Step 2: Create a Virtual Environment

```powershell
py -m venv .venv
```

### Step 3: Activate the Environment

```powershell
.venv\Scripts\activate
```

### Step 4: Install Dependencies

```powershell
pip install -r requirements.txt
```

## Configure Administrator Password

The Admin Key Registry requires an administrator password configured through Streamlit Secrets.

For local development, create the following file:

`.streamlit/secrets.toml`

Add this setting:

```toml
ADMIN_PASSWORD = "replace-with-a-long-private-password"
```

For Streamlit Community Cloud:

1. Open the application settings.
2. Navigate to **Secrets**.
3. Add the same TOML setting.

**Security Note:** Never upload `secrets.toml`, administrator passwords, or private keys to GitHub.

## Run the Application

Start the Streamlit application using:

```powershell
streamlit run app.py
```

The application will open in your browser.

## Run Tests

Execute the following command:

```powershell
pytest -v
```

The repository includes cryptographic tests for the implemented functionality. Run the command in the project environment to check the current test results.

## Security Considerations and Limitations

- This project is an educational prototype, not a production security product or PKI.
- The application does not currently implement X.509 certificate parsing, certificate-chain validation, Certificate Revocation Lists (CRLs), or Online Certificate Status Protocol (OCSP).
- Employee identity is not independently established by the application. The administrator must verify identity externally before registering a public key.
- Generated private keys are currently exported as PEM without encryption. Anyone who obtains a private key may be able to create signatures using that key.
- Private keys must be stored securely and must never be shared publicly.
- Uploaded documents are not encrypted. Digital signatures provide integrity checking, not document confidentiality.
- The approval workflow records up to three approvals but does not enforce a mandatory organizational role hierarchy.
- SQLite and the hosting environment are used for demonstration. Production deployment would require a protected persistent database, managed authentication, access controls, secure key management, backups, and robust audit controls.
- The application should not be used as the sole basis for legal, financial, or other high-stakes document acceptance.

## Possible Application Areas

The concepts demonstrated in this project may be relevant to document workflows in:

- Universities and educational institutions.
- Business organizations.
- Banks and financial institutions.
- Government departments.
- Healthcare organizations.

Real-world deployment in these environments would require appropriate security, identity verification, legal compliance, and organizational controls

**Live Streamlit Application:**

https://dd45qgcrlgde9yu7lr45u3.streamlit.app/

---

## Project Purpose

This project demonstrates how public-key cryptography, hashing, digital signatures, employee key registration, document verification, and approval records can be combined to build an academic document verification system.
