import streamlit as st
import pandas as pd
import hashlib
from datetime import datetime
from database import (
    init_db, add_activity, get_activities, clear_activities,
    register_employee, get_employees, set_employee_status,
    add_approval, get_approvals
)
from crypto_utils import (
    generate_key_pair, sign_document, verify_signature,
    public_key_fingerprint, document_sha256, evaluate_registered_trust
)
from reports import create_verification_pdf

st.set_page_config(page_title="Digital Signature & Certificate Verification",
                   page_icon="🔐", layout="wide")
init_db()
st.title("🔐 Digital Signature & Certificate Verification System")
st.caption("Academic prototype | RSA-PSS + SHA-256 | Admin-managed employee key directory")

with st.expander("Important security note"):
    st.write(
        "A signature can be mathematically valid without proving a person's real identity. "
        "In this improved classroom version, the verifier checks the public key against an "
        "employee key registered in this app by an administrator. This is still an educational "
        "prototype, not a production certificate authority (CA) or legal PKI."
    )

pages = [
    "Dashboard", "Admin Key Registry", "Generate Keys", "Sign Document",
    "Verify Document", "Approval Workflow", "Activity History",
    "Backend & Complete Workflow"
]
page = st.sidebar.radio("Navigation", pages)


def get_admin_password():
    try:
        return st.secrets.get("ADMIN_PASSWORD", "")
    except Exception:
        return ""


if page == "Dashboard":
    st.subheader("📊 Activity Dashboard")
    rows = get_activities()
    df = pd.DataFrame(rows)
    total = len(df)
    signed = int((df["action"] == "SIGNED").sum()) if total else 0
    verified = int((df["action"] == "VERIFIED").sum()) if total else 0
    valid = int(((df["action"] == "VERIFIED") & (df["signature_status"] == "VALID")).sum()) if total else 0
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total activities", total)
    c2.metric("Documents signed", signed)
    c3.metric("Verification attempts", verified)
    c4.metric("Valid signatures", valid)
    st.divider()
    if total:
        st.dataframe(df[["timestamp", "action", "filename", "signature_status", "trust_status"]],
                     use_container_width=True, hide_index=True)
    else:
        st.info("No activity yet. Register a key, sign a document, or verify a signature.")
    employees = get_employees(active_only=False)
    st.metric("Registered employee keys", len(employees))

elif page == "Admin Key Registry":
    st.subheader("🔑 Admin — Register authorized employee public keys")
    st.warning("Only the administrator should register keys after checking the employee's identity offline.")
    admin_password = get_admin_password()
    if not admin_password:
        st.error("ADMIN_PASSWORD is not configured. Add it to Streamlit Secrets before using this page.")
        st.code('ADMIN_PASSWORD = "choose-a-long-private-password"', language="toml")
        st.caption("Local setup: create .streamlit/secrets.toml. Streamlit Cloud: App settings → Secrets.")
    else:
        entered = st.text_input("Admin password", type="password")
        if entered == admin_password:
            st.success("Admin access granted for this session.")
            with st.form("register_employee_form"):
                name = st.text_input("Employee full name")
                role = st.selectbox("Employee role", ["Manager", "HR", "VC"])
                key_file = st.file_uploader("Employee public_key.pem", type=["pem"])
                submitted = st.form_submit_button("Register employee key")
            if submitted:
                try:
                    if not key_file:
                        raise ValueError("Upload the employee's public key.")
                    pem = key_file.getvalue()
                    fp = public_key_fingerprint(pem)
                    register_employee(name, role, pem, fp)
                    st.success(f"{name} ({role}) registered. Fingerprint: {fp}")
                    add_activity("KEY_REGISTERED", name, trust_status="TRUSTED",
                                 fingerprint=fp, details=f"Admin registered {role} public key.")
                except Exception as exc:
                    st.error(f"Registration failed: {exc}")
        elif entered:
            st.error("Incorrect admin password.")
    st.markdown("#### Employee key directory")
    all_employees = get_employees(active_only=False)
    if all_employees:
        st.dataframe(pd.DataFrame(all_employees)[["id", "name", "role", "fingerprint", "status", "registered_at"]],
                     use_container_width=True, hide_index=True)
        selected_id = st.selectbox("Select key to revoke/reactivate",
                                   [e["id"] for e in all_employees],
                                   format_func=lambda x: next(f'{e["name"]} — {e["role"]} ({e["status"]})' for e in all_employees if e["id"] == x))
        new_status = st.selectbox("New key status", ["REVOKED", "ACTIVE"])
        if st.button("Update selected key status"):
            if admin_password and entered == admin_password:
                set_employee_status(selected_id, new_status)
                st.success(f"Key status updated to {new_status}. Refresh the page.")
            else:
                st.error("Admin password is required to change key status.")
    else:
        st.info("No employee keys registered yet.")

elif page == "Generate Keys":
    st.subheader("Generate an RSA key pair")
    owner = st.text_input("Employee / signer label")
    if st.button("Generate RSA-2048 Key Pair", type="primary"):
        try:
            private_pem, public_pem, _, record = generate_key_pair(owner)
            st.session_state["generated_private"] = private_pem
            st.session_state["generated_public"] = public_pem
            st.success("Key pair generated. Give ONLY the public key to the Admin for registration.")
            st.write(f"**Key fingerprint:** `{record['fingerprint_sha256']}`")
        except Exception as exc:
            st.error(str(exc))
    if "generated_private" in st.session_state:
        st.warning("Keep the private key secret. Do not upload it to GitHub or send it to the Admin.")
        a, b = st.columns(2)
        a.download_button("Download private_key.pem", st.session_state["generated_private"],
                          "private_key.pem", mime="application/x-pem-file")
        b.download_button("Download public_key.pem", st.session_state["generated_public"],
                          "public_key.pem", mime="application/x-pem-file")

elif page == "Sign Document":
    st.subheader("Sign a document")
    doc = st.file_uploader("Choose document", key="sign_doc")
    private_file = st.file_uploader("Upload signer's private_key.pem", type=["pem"], key="sign_private")
    if st.button("Sign Document", type="primary", disabled=(doc is None or private_file is None)):
        try:
            signature = sign_document(doc.getvalue(), private_file.getvalue())
            st.session_state["last_signature"] = signature
            add_activity("SIGNED", doc.name, details="RSA-PSS/SHA-256 signature generated.")
            st.success("Signature created for the exact uploaded document bytes.")
            st.download_button("Download .sig file", signature, doc.name + ".sig",
                               mime="application/octet-stream")
        except Exception as exc:
            st.error(f"Signing failed: {exc}")

elif page == "Verify Document":
    st.subheader("Verify using an Admin-registered employee key")
    employees = get_employees(active_only=True)
    if not employees:
        st.warning("No active employee keys registered. Ask the Admin to register the signer's public key first.")
    else:
        employee_id = st.selectbox("Select the claimed signer",
            [e["id"] for e in employees],
            format_func=lambda x: next(f'{e["name"]} — {e["role"]}' for e in employees if e["id"] == x))
        employee = next(e for e in employees if e["id"] == employee_id)
        doc = st.file_uploader("Upload original document", key="verify_doc")
        sig = st.file_uploader("Upload .sig signature", key="verify_sig")
        if st.button("Verify Document", type="primary", disabled=(doc is None or sig is None)):
            try:
                pub = employee["public_key_pem"]
                valid = verify_signature(doc.getvalue(), sig.getvalue(), pub)
                trust = evaluate_registered_trust(pub, employee["public_key_pem"], employee["status"])
                status = "VALID" if valid else "INVALID"
                trust_status = "TRUSTED" if trust["trusted"] else "NOT TRUSTED"
                digest = document_sha256(doc.getvalue())
                approvals = get_approvals(digest)
                approval_summary = f"{len(approvals)} approval(s) recorded"
                interpretation = (
                    "The signature is valid and the public key belongs to an active employee record."
                    if valid and trust["trusted"] else
                    "The signature or registered-key trust check failed. Do not accept this document as approved."
                )
                result = {
                    "filename": doc.name,
                    "timestamp": datetime.now().astimezone().isoformat(timespec="seconds"),
                    "signature_status": status,
                    "trust_status": trust_status,
                    "employee_name": employee["name"],
                    "employee_role": employee["role"],
                    "fingerprint": trust["fingerprint"],
                    "approval_summary": approval_summary,
                    "interpretation": interpretation
                }
                st.session_state["last_result"] = result
                add_activity("VERIFIED", doc.name, status, trust_status, trust["fingerprint"], interpretation)
            except Exception as exc:
                st.error(f"Verification failed: {exc}")
        result = st.session_state.get("last_result")
        if result:
            st.divider()
            c1, c2 = st.columns(2)
            c1.metric("Signature", result["signature_status"])
            c2.metric("Registered key", result["trust_status"])
            st.write(f'**Signer:** {result["employee_name"]} ({result["employee_role"]})')
            st.write("**SHA-256 fingerprint:**")
            st.code(result["fingerprint"])
            st.info(result["interpretation"])
            st.download_button("Download verification PDF", create_verification_pdf(result),
                               "verification_report.pdf", mime="application/pdf")

elif page == "Approval Workflow":
    st.subheader("Manager → HR → VC approval workflow")
    st.caption("Each stage signs the exact same document bytes. Any change to the document creates a different SHA-256 hash.")
    doc = st.file_uploader("Upload document for approval", key="approval_doc")
    employees = get_employees(active_only=True)
    if doc:
        digest = document_sha256(doc.getvalue())
        existing = get_approvals(digest)
        order = ["Manager", "HR", "VC"]
        completed_roles = [a["role"] for a in existing]
        next_role = next((r for r in order if r not in completed_roles), None)
        st.write(f"**Document SHA-256:** `{digest}`")
        st.write("**Approval progress:** " + " → ".join([f"{r} ✓" if r in completed_roles else r for r in order]))
        if existing:
            st.dataframe(pd.DataFrame([{"Employee": a["name"], "Role": a["role"],
                                        "Time": a["timestamp"], "Key status": a["employee_status"]}
                                       for a in existing]), use_container_width=True, hide_index=True)
        if next_role is None:
            st.success("All three approval stages have been recorded.")
        else:
            st.info(f"Next required approval: {next_role}")
            role_employees = [e for e in employees if e["role"] == next_role]
            if not role_employees:
                st.warning(f"No active {next_role} key is registered. Ask Admin to register it.")
            else:
                chosen_id = st.selectbox("Approving employee", [e["id"] for e in role_employees],
                                         format_func=lambda x: next(e["name"] for e in role_employees if e["id"] == x))
                private_file = st.file_uploader(f"{next_role}'s private_key.pem", type=["pem"], key="approval_private")
                if st.button(f"Record {next_role} approval", disabled=(private_file is None)):
                    try:
                        emp = next(e for e in role_employees if e["id"] == chosen_id)
                        signature = sign_document(doc.getvalue(), private_file.getvalue())
                        if not verify_signature(doc.getvalue(), signature, emp["public_key_pem"]):
                            raise ValueError("This private key does not match the employee's registered public key.")
                        add_approval(digest, emp["id"], next_role, signature)
                        add_activity("APPROVED", doc.name, "VALID", "TRUSTED", emp["fingerprint"],
                                     f"{next_role} approval by {emp['name']}")
                        st.success(f"{next_role} approval recorded. Refresh to see the next stage.")
                    except Exception as exc:
                        st.error(f"Approval failed: {exc}")
    else:
        st.info("Upload the document to view or continue its approval workflow.")

elif page == "Activity History":
    st.subheader("🧾 Activity History")
    rows = get_activities()
    if rows:
        history = pd.DataFrame(rows)
        st.dataframe(history, use_container_width=True, hide_index=True)
        st.download_button("Download CSV", history.to_csv(index=False).encode("utf-8"),
                           "activity_history.csv", mime="text/csv")
        if st.button("Clear activity history"):
            clear_activities()
            st.success("Activity history cleared. Refresh the page.")
    else:
        st.info("No activity recorded yet.")

elif page == "Backend & Complete Workflow":
    st.subheader("🧩 Backend & Complete Workflow")
    st.write(
        "This section explains what happens behind the Streamlit screens: how the application "
        "creates keys, registers public keys, signs documents, verifies signatures, records approvals, "
        "stores activity and prepares a PDF report."
    )

    st.markdown("### 1. System architecture")
    st.code(
        "User\n"
        "  │\n"
        "  ▼\n"
        "Streamlit interface (app.py)\n"
        "  │  collects files and user actions\n"
        "  ├───────────────┐\n"
        "  ▼               ▼\n"
        "crypto_utils.py   database.py\n"
        "  │               │\n"
        "  │               └── SQLite database\n"
        "  │                   employees / approvals / activity\n"
        "  ▼\n"
        "RSA + SHA-256 cryptographic operations\n"
        "  │\n"
        "  ▼\n"
        "Verification result ──► reports.py ──► PDF report",
        language="text"
    )
    st.caption(
        "app.py is the controller and user interface. crypto_utils.py performs cryptographic "
        "operations. database.py stores application records. reports.py creates the PDF report."
    )

    st.markdown("### 2. Complete project workflow")
    workflow = [
        ("01 — Generate keys", "The app creates an RSA public/private key pair. The private key is kept by its owner; only the public key is submitted for registration."),
        ("02 — Register public key", "An administrator checks the employee outside the app and registers their public key, role and SHA-256 fingerprint."),
        ("03 — Sign document", "The signer uploads the document and private key. The app creates an RSA-PSS signature using SHA-256."),
        ("04 — Verify signature", "The verifier uploads the original document and .sig file, then selects the claimed signer. Verification checks whether the signature matches the exact document bytes and registered public key."),
        ("05 — Check key trust", "The app checks the selected employee record and whether its key status is ACTIVE. A mathematically valid signature alone does not establish a real-world identity."),
        ("06 — Multi-role approval", "The workflow requests approvals in order: Manager → HR → VC. Each approver must use a private key matching their registered public key."),
        ("07 — Save records and report", "The app records actions and approval information in SQLite and can create a downloadable PDF verification report.")
    ]
    for heading, detail in workflow:
        with st.container(border=True):
            st.markdown(f"**{heading}**")
            st.write(detail)

    st.markdown("### 3. Three core cryptographic concepts")
    with st.expander("A. RSA — Public-key cryptography", expanded=True):
        st.write(
            "RSA uses a mathematically related key pair. The public key can be shared and is used "
            "to verify a signature. The private key must remain secret and is used to create the signature. "
            "This project generates RSA-2048 keys."
        )
        st.code("Private key  → create signature\nPublic key   → verify signature", language="text")
    with st.expander("B. SHA-256 — Document fingerprint"):
        st.write(
            "SHA-256 converts the document's exact bytes into a fixed-length 256-bit digest "
            "(usually displayed as 64 hexadecimal characters). If the document changes, its digest "
            "will almost certainly change. A hash is not encryption and cannot be used to recover the document."
        )
        sample = st.text_area("Try the hash-change demo: edit the text", "My original document", key="hash_demo")
        digest = hashlib.sha256(sample.encode("utf-8")).hexdigest()
        st.write("**SHA-256 digest of the text above:**")
        st.code(digest)
        st.caption("Change even one character and compare the new digest.")
    with st.expander("C. RSA-PSS — Digital signature scheme"):
        st.write(
            "RSA-PSS is the padding/signature scheme used with RSA. In this project, SHA-256 "
            "is used with MGF1 based on SHA-256 and the cryptography library's maximum PSS salt length. "
            "The verifier checks the signature against the original document and public key."
        )
        st.code("Document bytes → SHA-256 (inside signature operation)\n"
                "Private key + RSA-PSS → digital signature\n"
                "Original bytes + signature + public key → VALID / INVALID", language="text")

    st.markdown("### 4. Database structure")
    st.write("The current backend uses SQLite (`verification_history.db`) with three main tables:")
    db_rows = [
        {"Table": "employees", "Purpose": "Stores employee name, role, public key, fingerprint, ACTIVE/REVOKED status and registration time."},
        {"Table": "approvals", "Purpose": "Stores document hash, employee ID, role, signature and approval timestamp."},
        {"Table": "activity", "Purpose": "Stores action history, filename, timestamp, signature/trust statuses, fingerprint and details."}
    ]
    st.dataframe(pd.DataFrame(db_rows), use_container_width=True, hide_index=True)

    st.markdown("### 5. Python files and their responsibilities")
    files_rows = [
        {"File": "app.py", "Responsibility": "Streamlit pages, navigation, user input and coordination of backend functions."},
        {"File": "crypto_utils.py", "Responsibility": "RSA key generation, PEM handling, SHA-256 fingerprints/hashes, RSA-PSS signing and verification, registered-key trust checks."},
        {"File": "database.py", "Responsibility": "SQLite initialization and employee, approval and activity database operations."},
        {"File": "reports.py", "Responsibility": "Builds the downloadable PDF verification report."},
        {"File": "requirements.txt", "Responsibility": "Lists the Python packages needed to run the app."}
    ]
    st.dataframe(pd.DataFrame(files_rows), use_container_width=True, hide_index=True)

    st.markdown("### 6. What the result means")
    st.success("VALID + TRUSTED means the signature matched the uploaded original document and the selected public key matched an active registered employee record.")
    st.warning("INVALID or NOT TRUSTED means the signature check or registered-key trust check failed. The document should not be accepted as verified.")
    st.info(
        "A recorded Manager → HR → VC sequence indicates that the app has stored those approval steps "
        "for the same document hash. It is an application workflow, not an independent legal approval authority."
    )

    st.markdown("### 7. Security boundaries and limitations")
    st.markdown(
        "- **Not a full certificate authority:** this project uses an app-managed public-key directory; it does not issue or validate X.509 certificates.\n"
        "- **Identity verification is external:** an administrator must independently check a person's identity before registering a key.\n"
        "- **Private-key handling:** signing keys are uploaded to the app process. Do not use real confidential documents or expose private keys in a public deployment.\n"
        "- **Database persistence:** the app uses local SQLite. On hosted environments, local files may not provide durable storage across restarts or redeployments.\n"
        "- **Production hardening:** a real deployment needs secure key custody, persistent managed storage, access controls, audit protections, backups and security review."
    )

st.divider()
st.caption("Classroom prototype only. Do not use for confidential or legally binding documents. Private keys are uploaded to the app process for signing; use secure offline signing and a persistent managed database before real deployment.")
