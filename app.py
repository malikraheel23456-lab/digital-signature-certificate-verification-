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
from certificate_utils import validate_x509_certificate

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
                suggested_roles = [
                    "Owner", "Employee", "Manager", "HR Officer", "Finance Officer",
                    "IT Officer", "Admin Officer", "Operations Officer", "Compliance Officer",
                    "Security Officer", "Department Head", "Director", "Principal", "Registrar", "VC"
                ]
                role_choice = st.selectbox("Designation (15 suggestions)", suggested_roles + ["Custom designation..."])
                custom_role = st.text_input("Custom designation (optional)", placeholder="Type another role if needed")
                role = custom_role.strip() if custom_role.strip() else ("" if role_choice == "Custom designation..." else role_choice)
                key_file = st.file_uploader("Employee public_key.pem", type=["pem"])
                submitted = st.form_submit_button("Register employee key")
            if submitted:
                try:
                    if not name.strip():
                        raise ValueError("Employee full name is required.")
                    if not role:
                        raise ValueError("Select a designation or type a custom designation.")
                    if not key_file:
                        raise ValueError("Upload the employee's public key.")
                    pem = key_file.getvalue()
                    fp = public_key_fingerprint(pem)
                    register_employee(name.strip(), role, pem, fp)
                    st.success(f"{name.strip()} ({role}) registered. Fingerprint: {fp}")
                    add_activity("KEY_REGISTERED", name.strip(), trust_status="TRUSTED",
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
        cert_file = st.file_uploader("Optional: signer X.509 certificate (.pem/.cer/.der)", type=["pem", "cer", "der"], key="verify_cert")
        ca_file = st.file_uploader("If using X.509: trusted root CA certificate (.pem/.cer/.der)", type=["pem", "cer", "der"], key="verify_ca")
        crl_file = st.file_uploader("Optional: issuer CRL (.pem/.crl)", type=["pem", "crl"], key="verify_crl")
        st.caption("For a complete certificate result, provide the signer's certificate and its trusted root CA. CRL checking is optional and requires the CA file.")
        if st.button("Verify Document", type="primary", disabled=(doc is None or sig is None)):
            try:
                pub = employee["public_key_pem"]
                valid = verify_signature(doc.getvalue(), sig.getvalue(), pub)
                trust = evaluate_registered_trust(pub, employee["public_key_pem"], employee["status"])
                cert_checks = None
                if cert_file is not None:
                    cert_checks = validate_x509_certificate(
                        cert_file.getvalue(), pub,
                        ca_file.getvalue() if ca_file else None,
                        crl_file.getvalue() if crl_file else None,
                    )
                status = "VALID" if valid else "INVALID"
                trust_ok = bool(trust["trusted"]) and (
                    cert_checks is None or cert_checks["overall_status"] == "PASS"
                )
                trust_status = "TRUSTED" if trust_ok else "NOT TRUSTED"
                digest = document_sha256(doc.getvalue())
                approvals = get_approvals(digest)
                approval_summary = f"{len(approvals)} approval(s) recorded"
                interpretation = (
                    "Signature and registered-key checks passed; supplied X.509 checks also passed."
                    if valid and trust_ok else
                    "One or more signature, registered-key or certificate checks failed or were incomplete. Do not accept this document as approved."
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
                    "certificate_status": cert_checks["overall_status"] if cert_checks else "NOT PROVIDED",
                    "certificate_subject": cert_checks.get("certificate_subject", "") if cert_checks else "",
                    "certificate_issuer": cert_checks.get("certificate_issuer", "") if cert_checks else "",
                    "certificate_expiry": cert_checks.get("not_after", "") if cert_checks else "",
                    "certificate_key_match": cert_checks.get("registered_key_status", "") if cert_checks else "",
                    "certificate_issuer_check": cert_checks.get("issuer_status", "") if cert_checks else "",
                    "certificate_revocation_check": cert_checks.get("revocation_status", "") if cert_checks else "",
                    "certificate_fingerprint": cert_checks.get("certificate_fingerprint_sha256", "") if cert_checks else "",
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
            st.markdown("#### X.509 certificate checks")
            cert_cols = st.columns(3)
            cert_cols[0].metric("Certificate", result.get("certificate_status", "NOT PROVIDED"))
            cert_cols[1].metric("Public-key match", result.get("certificate_key_match") or "NOT CHECKED")
            cert_cols[2].metric("Issuer validation", result.get("certificate_issuer_check") or "NOT CHECKED")
            if result.get("certificate_subject"):
                st.write("**Subject:**", result["certificate_subject"])
                st.write("**Issuer:**", result["certificate_issuer"])
                st.write("**Valid until:**", result["certificate_expiry"])
                st.write("**Revocation:**", result["certificate_revocation_check"])
                st.caption("A missing CA means issuer validation is NOT CHECKED. A missing CRL means revocation is NOT CHECKED; this app does not perform OCSP.")
            st.download_button("Download verification PDF", create_verification_pdf(result),
                               "verification_report.pdf", mime="application/pdf")

elif page == "Approval Workflow":
    st.subheader("Document approval workflow")
    st.caption("Each approval signs the exact same document bytes. Any change to the document creates a different SHA-256 hash.")
    doc = st.file_uploader("Upload document for approval", key="approval_doc")
    employees = get_employees(active_only=True)
    if doc:
        digest = document_sha256(doc.getvalue())
        existing = get_approvals(digest)
        approval_limit = 3
        completed = len(existing)
        st.write(f"**Document SHA-256:** `{digest}`")
        progress = [f"Approval {i + 1} ✓" if i < completed else f"Approval {i + 1}" for i in range(approval_limit)]
        st.write("**Approval progress:** " + " → ".join(progress))
        if existing:
            st.dataframe(pd.DataFrame([{"Approver": a["name"], "Designation": a["role"],
                                        "Approval": f"Approval {i + 1}", "Time": a["timestamp"],
                                        "Key status": a["employee_status"]}
                                       for i, a in enumerate(existing)]), use_container_width=True, hide_index=True)
        if completed >= approval_limit:
            st.success("All approval stages have been recorded.")
        else:
            st.info(f"Next approval: {completed + 1} of {approval_limit}")
            if not employees:
                st.warning("No active employees are registered. Register employee keys in Admin Key Registry.")
            else:
                chosen_id = st.selectbox("Approver", [e["id"] for e in employees],
                                         format_func=lambda x: next(e["name"] + " — " + e["role"] for e in employees if e["id"] == x))
                private_file = st.file_uploader("Approver's private key (.pem)", type=["pem"], key="approval_private")
                if st.button("Record approval", disabled=(private_file is None)):
                    try:
                        emp = next(e for e in employees if e["id"] == chosen_id)
                        signature = sign_document(doc.getvalue(), private_file.getvalue())
                        if not verify_signature(doc.getvalue(), signature, emp["public_key_pem"]):
                            raise ValueError("This private key does not match the employee's registered public key.")
                        add_approval(digest, emp["id"], emp["role"], signature)
                        add_activity("APPROVED", doc.name, "VALID", "TRUSTED", emp["fingerprint"],
                                    f"Approval {completed + 1} by {emp['name']}")
                        st.success(f"Approval {completed + 1} recorded. Refresh to continue.")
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
    st.subheader("🔐 Guided Backend Workflow — Step by Step")
    st.write(
        "Is page par aap actual backend operations run kar sakti hain. Har step ka button real "
        "cryptographic function ya SQLite database operation execute karta hai. Green status "
        "sirf tab show hota hai jab operation waqai complete ho."
    )

    # Keep the guided workflow isolated from the production/demo keys on other pages.
    workflow_defaults = {
        "guided_private_key": None,
        "guided_public_key": None,
        "guided_key_fingerprint": None,
        "guided_employee_id": None,
        "guided_signed_document_hash": None,
        "guided_signature": None,
        "guided_verification": None,
    }
    for state_key, default_value in workflow_defaults.items():
        if state_key not in st.session_state:
            st.session_state[state_key] = default_value

    def workflow_step(number, title, description, done):
        icon = "✅" if done else "⬜"
        with st.container(border=True):
            st.markdown(f"**{icon} STEP {number} — {title}**")
            st.caption(description)
            st.caption("Status: COMPLETED" if done else "Status: WAITING")

    registered_people = get_employees(active_only=True)
    key_ready = st.session_state.guided_public_key is not None
    employee_ready = st.session_state.guided_employee_id is not None and any(
        e["id"] == st.session_state.guided_employee_id for e in registered_people
    )

    # The uploaded document is used consistently for hashing, signing, verification and approvals.
    st.markdown("### Select the document for this workflow")
    workflow_doc = st.file_uploader(
        "Upload one document (PDF, DOCX, TXT, or any file)",
        key="guided_workflow_document"
    )
    if workflow_doc is not None:
        current_doc_bytes = workflow_doc.getvalue()
        current_doc_hash = document_sha256(current_doc_bytes)
        st.write(f"**Selected file:** {workflow_doc.name}  ")
        st.write("**Document SHA-256:**")
        st.code(current_doc_hash)
        if st.session_state.guided_signed_document_hash and current_doc_hash != st.session_state.guided_signed_document_hash:
            st.warning("Document changed after signing. The previous signature will not verify against this new version.")
    else:
        current_doc_bytes = None
        current_doc_hash = None
        st.info("Start by uploading the document you want to sign and approve.")

    # Live progress overview
    st.markdown("### Workflow progress")
    progress_cols = st.columns(5)
    progress_states = [
        key_ready,
        employee_ready,
        st.session_state.guided_signature is not None,
        st.session_state.guided_verification is True,
        bool(current_doc_hash and len(get_approvals(current_doc_hash)) >= 3),
    ]
    progress_titles = ["Generate keys", "Register public key", "Sign document", "Verify signature", "3 approvals"]
    for col, title, done in zip(progress_cols, progress_titles, progress_states):
        with col:
            col.metric(title, "Done" if done else "Pending")

    st.divider()
    st.markdown("### Step 1 — Generate RSA key pair")
    st.write(
        "Backend: `generate_key_pair()` creates an RSA-2048 private/public key pair. "
        "The private key signs the document; the public key is used for verification."
    )
    if st.button("Step 1: Generate RSA-2048 keys", type="primary", key="guided_generate_keys"):
        try:
            priv_pem, pub_pem, _, key_record = generate_key_pair("Guided Workflow Signer")
            st.session_state.guided_private_key = priv_pem
            st.session_state.guided_public_key = pub_pem
            st.session_state.guided_key_fingerprint = key_record["fingerprint_sha256"]
            st.session_state.guided_employee_id = None
            st.session_state.guided_signature = None
            st.session_state.guided_signed_document_hash = None
            st.session_state.guided_verification = None
            st.success("Step 1 complete: RSA-2048 key pair generated by the backend.")
            add_activity("WORKFLOW_KEYS_GENERATED", "Guided workflow", "CREATED", "PENDING",
                         key_record["fingerprint_sha256"], "Guided workflow generated RSA-2048 key pair.")
        except Exception as exc:
            st.error(f"Key generation failed: {exc}")
    if key_ready:
        st.write("**Generated public-key fingerprint:**")
        st.code(st.session_state.guided_key_fingerprint)
        dl1, dl2 = st.columns(2)
        dl1.download_button("Download private key (keep secret)", st.session_state.guided_private_key,
                            "guided_private_key.pem", mime="application/x-pem-file",
                            key="guided_private_download")
        dl2.download_button("Download public key (for Admin registry)", st.session_state.guided_public_key,
                            "guided_public_key.pem", mime="application/x-pem-file",
                            key="guided_public_download")
        st.warning("Private key secret rakhein. Isay kisi ke saath share ya GitHub par upload na karein.")

    st.divider()
    st.markdown("### Step 2 — Register the public key in SQLite")
    st.write(
        "Backend: `public_key_fingerprint()` fingerprint calculate karta hai aur "
        "`register_employee()` employee record ko SQLite `employees` table mein save karta hai. "
        "Registration sirf configured Admin password ke saath allowed hai."
    )
    admin_password = get_admin_password()
    if not admin_password:
        st.error("Admin password configured nahi hai. Streamlit Secrets mein ADMIN_PASSWORD set karein; registration ko bypass nahi kiya jayega.")
    else:
        admin_entry = st.text_input("Admin password to authorize registration", type="password", key="guided_admin_password")
        signer_name = st.text_input("Employee / signer name", value="Guided Workflow Signer", key="guided_signer_name")
        signer_role = st.text_input("Designation", value="Employee", key="guided_signer_role")
        if st.button("Step 2: Register generated public key", disabled=not key_ready, key="guided_register_key"):
            try:
                if admin_entry != admin_password:
                    raise ValueError("Incorrect Admin password.")
                if not signer_name.strip() or not signer_role.strip():
                    raise ValueError("Name and designation are required.")
                fp = public_key_fingerprint(st.session_state.guided_public_key)
                register_employee(signer_name.strip(), signer_role.strip(), st.session_state.guided_public_key, fp)
                matched = [e for e in get_employees(active_only=True) if e["fingerprint"] == fp]
                if not matched:
                    raise RuntimeError("Key was saved but could not be found in the active registry.")
                st.session_state.guided_employee_id = matched[0]["id"]
                add_activity("WORKFLOW_KEY_REGISTERED", signer_name.strip(), "REGISTERED", "TRUSTED", fp,
                             f"Guided workflow registered {signer_role.strip()} public key.")
                st.success("Step 2 complete: public key saved in the SQLite employee registry.")
            except Exception as exc:
                st.error(f"Registration failed: {exc}")
    if employee_ready:
        person = next(e for e in registered_people if e["id"] == st.session_state.guided_employee_id)
        st.success(f"Registered record: {person['name']} — {person['role']} ({person['status']})")

    st.divider()
    st.markdown("### Step 3 — Sign the uploaded document")
    st.write(
        "Backend: `document_sha256()` calculates the document digest. `sign_document()` signs "
        "the exact uploaded bytes using RSA-PSS with SHA-256. Document encrypt nahi hota; "
        "signature integrity aur signer-key possession check karne ke liye hota hai."
    )
    sign_ready = current_doc_bytes is not None and key_ready and employee_ready
    if st.button("Step 3: Sign document with generated private key", disabled=not sign_ready,
                 type="primary", key="guided_sign_document"):
        try:
            sig = sign_document(current_doc_bytes, st.session_state.guided_private_key)
            st.session_state.guided_signature = sig
            st.session_state.guided_signed_document_hash = current_doc_hash
            st.session_state.guided_verification = None
            add_activity("WORKFLOW_SIGNED", workflow_doc.name, "SIGNED", "PENDING",
                         st.session_state.guided_key_fingerprint,
                         f"RSA-PSS signature created for SHA-256 {current_doc_hash}.")
            st.success("Step 3 complete: digital signature generated for this exact document version.")
        except Exception as exc:
            st.error(f"Signing failed: {exc}")
    if st.session_state.guided_signature is not None:
        st.write("**Signature size:**", f"{len(st.session_state.guided_signature)} bytes")
        st.download_button("Download generated signature (.sig)", st.session_state.guided_signature,
                           "guided_document.sig", mime="application/octet-stream",
                           key="guided_signature_download")
        st.write("**Hash recorded at signing:**")
        st.code(st.session_state.guided_signed_document_hash or "")

    st.divider()
    st.markdown("### Step 4 — Verify the digital signature")
    st.write(
        "Backend: `verify_signature()` uses the registered employee public key to verify the "
        "signature against the current document bytes. `evaluate_registered_trust()` separately "
        "checks that the employee key record is ACTIVE and matches."
    )
    verify_ready = (
        current_doc_bytes is not None and st.session_state.guided_signature is not None
        and employee_ready
    )
    if st.button("Step 4: Run signature + registered-key verification", disabled=not verify_ready,
                 key="guided_verify_signature"):
        try:
            selected_person = next(e for e in get_employees(active_only=True)
                                   if e["id"] == st.session_state.guided_employee_id)
            signature_ok = verify_signature(current_doc_bytes, st.session_state.guided_signature,
                                            selected_person["public_key_pem"])
            trust_result = evaluate_registered_trust(selected_person["public_key_pem"],
                                                     selected_person["public_key_pem"],
                                                     selected_person["status"])
            same_version = current_doc_hash == st.session_state.guided_signed_document_hash
            overall_ok = signature_ok and trust_result["trusted"] and same_version
            st.session_state.guided_verification = overall_ok
            add_activity("WORKFLOW_VERIFIED", workflow_doc.name,
                         "VALID" if signature_ok else "INVALID",
                         "TRUSTED" if overall_ok else "NOT TRUSTED",
                         selected_person["fingerprint"],
                         "Guided workflow verification: " + ("PASS" if overall_ok else "FAIL") +
                         f"; document hash {current_doc_hash}.")
            if overall_ok:
                st.success("Step 4 complete: signature VALID, registered key TRUSTED, document unchanged.")
            else:
                st.error("Verification failed. Document may have changed, signature may be invalid, or key may not be trusted.")
        except Exception as exc:
            st.error(f"Verification failed: {exc}")
    if st.session_state.guided_verification is not None:
        st.metric("Verification result", "PASS" if st.session_state.guided_verification else "FAIL")

    st.divider()
    st.markdown("### Step 5 — Complete the three approval stages")
    st.write(
        "Backend: each approver signs the same document bytes. The app verifies that uploaded "
        "private key matches the selected active employee's registered public key before saving "
        "the approval signature in SQLite. Existing project logic allows any active registered "
        "employee at each stage; it does not enforce a fixed Manager → HR → VC role order."
    )
    if current_doc_hash:
        approval_rows = get_approvals(current_doc_hash)
        approval_count = len(approval_rows)
        stage_cols = st.columns(3)
        for idx, col in enumerate(stage_cols, start=1):
            with col:
                with st.container(border=True):
                    st.markdown(f"**Approval {idx}**")
                    st.success("Recorded" if idx <= approval_count else "Waiting")
                    if idx <= approval_count:
                        st.caption(f"{approval_rows[idx-1]['name']} — {approval_rows[idx-1]['role']}")
        if approval_count >= 3:
            st.success("All three approval records are saved for this document hash.")
        elif not progress_states[3]:
            st.info("Complete Step 4 successfully before recording approvals.")
        elif not registered_people:
            st.warning("No active registered approvers available.")
        else:
            st.caption(f"Next approval stage: {approval_count + 1} of 3")
            approver_id = st.selectbox(
                "Select approver", [e["id"] for e in registered_people],
                format_func=lambda eid: next(f"{e['name']} — {e['role']}" for e in registered_people if e["id"] == eid),
                key="guided_approver_select"
            )
            approver_private = st.file_uploader("Selected approver's private key (.pem)",
                                                type=["pem"], key="guided_approver_private")
            if st.button("Record next approval", disabled=approver_private is None,
                         key="guided_record_approval"):
                try:
                    approver = next(e for e in registered_people if e["id"] == approver_id)
                    approval_sig = sign_document(current_doc_bytes, approver_private.getvalue())
                    if not verify_signature(current_doc_bytes, approval_sig, approver["public_key_pem"]):
                        raise ValueError("Uploaded private key does not match this approver's registered public key.")
                    # Re-check current count before insert to avoid displaying an incorrect stage.
                    latest_approvals = get_approvals(current_doc_hash)
                    if len(latest_approvals) >= 3:
                        raise ValueError("All three approval stages are already recorded.")
                    add_approval(current_doc_hash, approver["id"], approver["role"], approval_sig)
                    add_activity("WORKFLOW_APPROVED", workflow_doc.name, "VALID", "TRUSTED",
                                 approver["fingerprint"],
                                 f"Approval {len(latest_approvals) + 1} recorded by {approver['name']}.")
                    st.success(f"Approval {len(latest_approvals) + 1} successfully verified and saved in SQLite.")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Approval failed: {exc}")
    else:
        st.info("Upload a document above to enable the approval stages.")

    st.divider()
    st.markdown("### Step 6 — View actual backend records")
    st.write("Yahan live SQLite database se records read hote hain — sample/demo rows nahi.")
    live_activities = get_activities(limit=30)
    if live_activities:
        activity_df = pd.DataFrame(live_activities)
        visible_columns = [c for c in ["timestamp", "action", "filename", "signature_status",
                                       "trust_status", "fingerprint", "details"] if c in activity_df.columns]
        st.dataframe(activity_df[visible_columns], use_container_width=True, hide_index=True)
    else:
        st.info("Abhi koi backend activity record nahi hui.")
    with st.expander("Which backend file performs each operation?"):
        backend_rows = [
            {"Step": "Key generation", "Python file": "crypto_utils.py", "Function / table": "generate_key_pair()"},
            {"Step": "Public-key fingerprint", "Python file": "crypto_utils.py", "Function / table": "public_key_fingerprint()"},
            {"Step": "Employee registration", "Python file": "database.py", "Function / table": "register_employee() → employees"},
            {"Step": "Document hash", "Python file": "crypto_utils.py", "Function / table": "document_sha256()"},
            {"Step": "Digital signing", "Python file": "crypto_utils.py", "Function / table": "sign_document() — RSA-PSS / SHA-256"},
            {"Step": "Signature verification", "Python file": "crypto_utils.py", "Function / table": "verify_signature()"},
            {"Step": "Approval persistence", "Python file": "database.py", "Function / table": "add_approval() → approvals"},
            {"Step": "Activity audit trail", "Python file": "database.py", "Function / table": "add_activity() → activity"},
        ]
        st.dataframe(pd.DataFrame(backend_rows), use_container_width=True, hide_index=True)

    st.markdown("### Important: certificate checks")
    st.info(
        "X.509 certificate, trusted root CA aur optional CRL validation abhi Verify Document tab "
        "mein hoti hai. Is guided workflow mein key-registry trust check run hota hai; dono trust "
        "mechanisms ko same cheez na samjhein."
    )
    st.warning(
        "Academic prototype only: private keys app process mein upload hoti hain; SQLite local "
        "storage use karta hai; fixed organizational role order, multi-level certificate path "
        "building aur OCSP implement nahi hain. Confidential ya legally binding documents use na karein."
    )

