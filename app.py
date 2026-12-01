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
                role_options = [
                    "Owner", "Employee", "Manager", "HR Officer", "Finance Officer",
                    "IT Officer", "Admin Officer", "Operations Officer", "Compliance Officer",
                    "Security Officer", "Department Head", "Director", "Principal", "Registrar",
                    "VC", "Custom designation..."
                ]
                selected_role = st.selectbox("Designation (choose a suggestion or select custom)", role_options)
                custom_role = st.text_input("Type custom designation (optional)", placeholder="e.g., Assistant Director Research")
                role = custom_role.strip() if custom_role.strip() else ("" if selected_role == "Custom designation..." else selected_role)
                key_file = st.file_uploader("Employee public_key.pem", type=["pem"])
                submitted = st.form_submit_button("Register employee key")
            if submitted:
                try:
                    if not role:
                        raise ValueError("Select a designation or type a custom designation.")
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
    st.subheader("🔐 Interactive Project Workflow & Crypto Testing Lab")
    st.write(
        "Explore the complete journey of a document in this system, understand the role of each "
        "cryptographic algorithm, and run a real signing/verification test inside this page."
    )

    st.markdown("### 1. How the complete project works")
    st.caption("Follow the arrows from left to right. Each stage connects to the next stage.")
    stages = [
        ("1. Generate keys", "RSA-2048 creates a private key and a related public key."),
        ("2. Register public key", "Admin stores the employee's public key, role and fingerprint."),
        ("3. Sign document", "The signer uses their private key to create an RSA-PSS signature."),
        ("4. Verify signature", "The verifier checks the signature using the registered public key."),
        ("5. Check trust", "The app checks whether the public key belongs to an ACTIVE registered record."),
        ("6. Approve", "Manager → HR → VC approve the same document hash in sequence."),
        ("7. Record & report", "SQLite stores activity/approval records; reports.py creates a PDF report.")
    ]
    flow_cols = st.columns(4)
    for i, (heading, detail) in enumerate(stages):
        with flow_cols[i % 4]:
            with st.container(border=True):
                st.markdown(f"**{heading}**")
                st.caption(detail)
        if i in (2, 5):
            st.markdown("")

    st.markdown("#### Explore one workflow stage")
    stage_names = [item[0] for item in stages]
    chosen_stage = st.selectbox("Choose a stage to inspect", stage_names, key="workflow_stage_explorer")
    stage_index = stage_names.index(chosen_stage)
    st.info(stages[stage_index][1])
    explanations = [
        "The app calls generate_key_pair() from crypto_utils.py. The private key must remain secret. Only the public key is shared with the administrator.",
        "The Admin Key Registry saves the employee name, role, public key, fingerprint and ACTIVE/REVOKED status in the employees table.",
        "The app reads the exact uploaded file bytes and calls sign_document(). The private key creates a digital signature; the document itself is not encrypted.",
        "The verifier supplies the original document, signature file and claimed signer. verify_signature() checks whether the signature matches those exact bytes and that public key.",
        "evaluate_registered_trust() compares the public-key fingerprints and checks the employee key status. A valid signature alone does not prove a real-world identity.",
        "Approval Workflow enforces Manager → HR → VC order. Each role signs the same document bytes, and the app checks that the private key matches that role's registered public key.",
        "database.py stores the activity and approval records in SQLite. reports.py creates a downloadable PDF verification report."
    ]
    st.write(explanations[stage_index])

    st.markdown("### 2. Cryptographic algorithms used in this project")
    algo_tabs = st.tabs(["RSA-2048", "SHA-256", "RSA-PSS"])
    with algo_tabs[0]:
        st.markdown("**Purpose: create a public/private key pair.**")
        st.write(
            "RSA is asymmetric (public-key) cryptography. The private key is used to sign; "
            "the matching public key is used to verify. This project generates 2048-bit RSA keys."
        )
        st.code("RSA-2048 key generation\nPrivate key ──► kept secret; creates signature\nPublic key  ──► registered/shared; verifies signature", language="text")
    with algo_tabs[1]:
        st.markdown("**Purpose: create a fixed-length fingerprint of document content.**")
        st.write(
            "SHA-256 produces a 256-bit digest, normally shown as 64 hexadecimal characters. "
            "Changing even one character changes the digest. Hashing is not encryption: the original "
            "text cannot be recovered from the digest."
        )
        hash_sample = st.text_area(
            "Try SHA-256: edit this sample text",
            "This is my original document.",
            key="interactive_sha256_text"
        )
        st.code(document_sha256(hash_sample.encode("utf-8")), language="text")
        st.caption("Edit the text and watch the digest change.")
    with algo_tabs[2]:
        st.markdown("**Purpose: create and verify the digital signature.**")
        st.write(
            "RSA-PSS is the signature padding scheme used with RSA. This project combines RSA-PSS "
            "with MGF1(SHA-256), SHA-256 and the maximum permitted PSS salt length. The signer signs "
            "the document bytes; the verifier checks them with the matching public key."
        )
        st.code(
            "Document bytes + Private RSA key\n"
            "          │\n"
            "          ▼\n"
            "     RSA-PSS / SHA-256\n"
            "          │\n"
            "          ▼\n"
            "     Digital signature\n\n"
            "Original bytes + Signature + Public key\n"
            "          │\n"
            "          ▼\n"
            "      VALID / INVALID",
            language="text"
        )

    st.markdown("### 3. Run a real interactive signing and verification test")
    st.warning(
        "This is a temporary demonstration key generated inside the app session. "
        "Do not upload confidential documents or use this demo key for real approvals."
    )
    demo_text = st.text_area(
        "Enter the document text you want to test",
        "Purchase Order #PO-1042\nAmount: PKR 250,000\nApproved for processing.",
        height=130,
        key="crypto_lab_document"
    )
    demo_bytes = demo_text.encode("utf-8")
    st.write("**Current document SHA-256:**")
    st.code(document_sha256(demo_bytes), language="text")

    key_col, sign_col, verify_col = st.columns(3)
    with key_col:
        if st.button("① Generate demo RSA keys", type="primary", key="lab_generate_keys"):
            try:
                priv, pub, _, record = generate_key_pair("Interactive Demo Signer")
                st.session_state["lab_private_key"] = priv
                st.session_state["lab_public_key"] = pub
                st.session_state["lab_key_fingerprint"] = record["fingerprint_sha256"]
                st.session_state.pop("lab_signature", None)
                st.session_state.pop("lab_verified", None)
                st.success("Demo RSA-2048 key pair generated.")
            except Exception as exc:
                st.error(f"Key generation failed: {exc}")
    with sign_col:
        has_keys = "lab_private_key" in st.session_state and "lab_public_key" in st.session_state
        if st.button("② Sign current document", disabled=not has_keys, key="lab_sign_document"):
            try:
                st.session_state["lab_signature"] = sign_document(
                    demo_bytes, st.session_state["lab_private_key"]
                )
                st.session_state["lab_signed_hash"] = document_sha256(demo_bytes)
                st.session_state.pop("lab_verified", None)
                st.success("RSA-PSS signature created.")
            except Exception as exc:
                st.error(f"Signing failed: {exc}")
    with verify_col:
        has_signature = "lab_signature" in st.session_state
        if st.button("③ Verify current document", disabled=not has_signature, key="lab_verify_document"):
            try:
                is_valid = verify_signature(
                    demo_bytes,
                    st.session_state["lab_signature"],
                    st.session_state["lab_public_key"]
                )
                trust = evaluate_registered_trust(
                    st.session_state["lab_public_key"],
                    st.session_state["lab_public_key"],
                    "ACTIVE"
                )
                st.session_state["lab_verified"] = {
                    "valid": is_valid,
                    "trusted": trust["trusted"],
                    "tested_hash": document_sha256(demo_bytes)
                }
            except Exception as exc:
                st.error(f"Verification failed: {exc}")

    if "lab_key_fingerprint" in st.session_state:
        st.markdown("**Demo public-key fingerprint**")
        st.code(st.session_state["lab_key_fingerprint"])
        st.caption("This fingerprint identifies the demo public key; it is not a certificate or identity proof.")

    if "lab_signature" in st.session_state:
        st.success("A digital signature is available for the document version that was signed.")
        st.write("**Hash at signing time:**")
        st.code(st.session_state.get("lab_signed_hash", ""))
        st.download_button(
            "Download demo signature (.sig)",
            st.session_state["lab_signature"],
            "interactive_demo.sig",
            mime="application/octet-stream",
            key="lab_download_signature"
        )
        if "lab_verified" in st.session_state:
            result = st.session_state["lab_verified"]
            r1, r2 = st.columns(2)
            r1.metric("Signature check", "VALID" if result["valid"] else "INVALID")
            r2.metric("Demo key status", "TRUSTED" if result["trusted"] else "NOT TRUSTED")
            if result["valid"] and result["trusted"]:
                st.success("The signature matches the current document and the demo public key is marked ACTIVE in this test.")
            else:
                st.error("The signature did not pass the current test. Check whether the document was edited after signing.")

    st.markdown("#### Tamper test — change the document after signing")
    st.write(
        "This test verifies the original signature against altered text. It should fail because "
        "the signature belongs to the exact document bytes that were signed."
    )
    tampered_text = st.text_area(
        "Edit this text to simulate a changed document",
        demo_text + "\nChanged after signing.",
        height=110,
        key="crypto_lab_tampered_document"
    )
    if st.button(
        "Test signature against changed document",
        disabled=("lab_signature" not in st.session_state),
        key="lab_tamper_test"
    ):
        try:
            tampered_valid = verify_signature(
                tampered_text.encode("utf-8"),
                st.session_state["lab_signature"],
                st.session_state["lab_public_key"]
            )
            st.session_state["lab_tamper_result"] = tampered_valid
        except Exception as exc:
            st.error(f"Tamper test failed to run: {exc}")
    if "lab_tamper_result" in st.session_state:
        if st.session_state["lab_tamper_result"]:
            st.error("Unexpected result: signature matched. Check that the changed text differs from the signed document.")
        else:
            st.success("Expected result: INVALID. The changed document does not match the original signature.")

    st.markdown("### 4. Manager → HR → VC approval flow")
    st.write(
        "The real Approval Workflow tab processes approvals in this strict order. The next role can "
        "approve only after the previous role's approval is recorded for the same document hash."
    )
    role_flow = ["Manager", "HR", "VC"]
    registered = get_employees(active_only=False)
    st.markdown("#### Registered designations (dynamic directory)")
    all_roles = sorted({e["role"] for e in registered}, key=str.casefold)
    if all_roles:
        role_cols = st.columns(3)
        for idx, role in enumerate(all_roles):
            role_records = [e for e in registered if e["role"] == role]
            with role_cols[idx % 3]:
                with st.container(border=True):
                    st.markdown(f"**{role}**")
                    for person in role_records:
                        status_label = "Active" if person["status"] == "ACTIVE" else "Revoked"
                        st.write(f'{person["name"]} — {status_label}')
    else:
        st.info("No employee designations registered yet.")
    st.caption("The directory displays any designation typed during registration. Custom designations are not automatically added to the fixed approval sequence.")

    st.markdown("#### Required approval sequence (fixed in this prototype)")
    role_cols = st.columns(3)
    for col, role in zip(role_cols, role_flow):
        role_records = [e for e in registered if e["role"] == role]
        with col:
            with st.container(border=True):
                st.markdown(f"**{role}**")
                if role_records:
                    for person in role_records:
                        status_label = "Active" if person["status"] == "ACTIVE" else "Revoked"
                        st.write(f'{person["name"]} — {status_label}')
                else:
                    st.caption("No key registered for this role yet.")
    st.info("The main Approval Workflow still requires Manager → HR → VC in that order. Register those exact designations for the approvers; other custom designations are shown in the dynamic directory only.")

    st.markdown("### 5. What is happening behind the screens?")
    backend_rows = [
        {"Component": "app.py", "What it does": "Displays pages, collects inputs and connects the workflow."},
        {"Component": "crypto_utils.py", "What it does": "Generates RSA keys, hashes documents, signs and verifies signatures, checks key fingerprints."},
        {"Component": "database.py", "What it does": "Stores registered public keys, approvals and activity history in SQLite."},
        {"Component": "reports.py", "What it does": "Creates the downloadable PDF verification report."}
    ]
    st.dataframe(pd.DataFrame(backend_rows), use_container_width=True, hide_index=True)

    st.markdown("### 6. Understand the result")
    st.success("VALID means the signature matches the exact document bytes and the public key used for verification.")
    st.warning("INVALID means the signature does not match the document and key combination. The document may have changed, or the wrong signature/key may have been supplied.")
    st.info(
        "TRUSTED in the main application means the public key matches an ACTIVE key record in this app. "
        "It does not independently prove a person's legal identity and is not an X.509 certificate check."
    )

    st.markdown("### 7. Important project limitations")
    st.markdown(
        "- This is an educational public-key registry, not a full Certificate Authority (CA) or X.509 certificate validation system.\n"
        "- The administrator must verify an employee's identity independently before registering their public key.\n"
        "- Private keys are uploaded to the app process for signing; never use real confidential documents in this public demo.\n"
        "- SQLite is local storage. Streamlit hosting may not guarantee that local database files persist across resets or redeployments.\n"
        "- Production use would require secure private-key custody, persistent database hosting, access controls, backups and a security review."
    )

st.divider()
st.caption("Classroom prototype only. Do not use for confidential or legally binding documents. Private keys are uploaded to the app process for signing; use secure offline signing and a persistent managed database before real deployment.")
