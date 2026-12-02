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

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=DM+Sans:wght@400;500;600;700;800&family=Space+Grotesk:wght@500;600;700&display=swap');
:root {
 --blue-0:#050b18; --blue-1:#08152b; --blue-2:#0d2140; --blue-3:#12315b;
 --blue-4:#19477d; --blue-5:#2864a5; --blue-6:#4b8bd0;
 --blue-7:#83b5eb; --blue-8:#b9d7f5; --blue-9:#dcecff;
}
.stApp {
 background:
   radial-gradient(ellipse at 8% 0%,rgba(34,91,158,.30),transparent 36%),
   radial-gradient(ellipse at 92% 12%,rgba(37,78,145,.24),transparent 32%),
   linear-gradient(145deg,var(--blue-0),var(--blue-1) 55%,#071126);
 color:var(--blue-9); font-family:'DM Sans',sans-serif;
}
[data-testid="stHeader"] {background:rgba(5,11,24,.88);}
.block-container {max-width:1380px;padding-top:2rem;padding-bottom:3rem;}
h1,h2,h3,h4 {font-family:'Space Grotesk',sans-serif !important;letter-spacing:-.025em;color:var(--blue-9)!important;}
h1 {font-size:2.25rem!important;font-weight:700!important;}
h2 {font-weight:650!important;}
p,label,.stCaption,[data-testid="stMarkdownContainer"] {color:var(--blue-8);}
[data-testid="stSidebar"] {
 background:linear-gradient(180deg,#0d2140 0%,#08152b 100%);
 border-right:1px solid rgba(131,181,235,.22);
}
[data-testid="stSidebar"]>div {padding-top:1.3rem;}
[data-testid="stSidebar"] [data-testid="stRadio"]>div {gap:.42rem;}
[data-testid="stSidebar"] [role="radiogroup"] label {
 background:rgba(40,100,165,.13);border:1px solid rgba(131,181,235,.17);
 border-radius:11px;padding:.55rem .75rem;transition:all .18s ease;
}
[data-testid="stSidebar"] [role="radiogroup"] label:hover {
 background:rgba(75,139,208,.28);border-color:rgba(131,181,235,.55);
}
[data-testid="stMetric"] {
 background:linear-gradient(145deg,rgba(18,49,91,.96),rgba(9,27,53,.98));
 border:1px solid rgba(131,181,235,.25);padding:17px 18px;
 border-radius:16px;box-shadow:0 12px 30px rgba(0,0,0,.20);
}
[data-testid="stMetricLabel"] {color:var(--blue-7)!important;}
[data-testid="stMetricValue"] {color:var(--blue-9)!important;font-family:'Space Grotesk',sans-serif;}
div[data-testid="stForm"],div[data-testid="stExpander"],div[data-testid="stDataFrame"],
div[data-testid="stFileUploader"],div[data-testid="stAlert"] {border-radius:14px;}
div[data-testid="stExpander"],div[data-testid="stForm"] {
 background:rgba(13,33,64,.84);border:1px solid rgba(131,181,235,.23);
}
div[data-testid="stFileUploader"] section {
 background:rgba(13,33,64,.88);border:1px dashed rgba(131,181,235,.55);
 border-radius:13px;
}
.stButton>button,.stDownloadButton>button,[data-testid="stFormSubmitButton"]>button {
 border-radius:11px;border:1px solid rgba(131,181,235,.52);
 background:linear-gradient(115deg,#19477d,#2864a5 55%,#3978bb);
 color:#dcecff!important;font-weight:700;padding:.55rem 1rem;
 transition:transform .16s ease,filter .16s ease;
}
.stButton>button:hover,.stDownloadButton>button:hover,
[data-testid="stFormSubmitButton"]>button:hover {
 transform:translateY(-1px);filter:brightness(1.16);color:#eaf4ff!important;
}
.stTextInput input,.stSelectbox [data-baseweb="select"],
.stTextArea textarea,.stNumberInput input {
 background:#091a34!important;color:#dcecff!important;
 border-color:rgba(131,181,235,.32)!important;border-radius:10px!important;
}
[data-baseweb="popover"],[data-baseweb="menu"] {background:#10294d!important;}
[data-baseweb="menu"] * {color:#dcecff!important;}
hr {border-color:rgba(131,181,235,.22)!important;}
div[data-testid="stDataFrame"] {border:1px solid rgba(131,181,235,.24);}
.app-hero {
 position:relative;overflow:hidden;padding:29px 31px;margin:0 0 23px;
 border-radius:20px;border:1px solid rgba(131,181,235,.34);
 background:linear-gradient(115deg,rgba(13,38,75,.98),rgba(19,58,105,.96) 58%,rgba(27,73,127,.94));
 box-shadow:0 20px 55px rgba(0,0,0,.28);
}
.app-hero:after {
 content:"";position:absolute;width:240px;height:240px;right:-65px;top:-115px;
 border:1px solid rgba(185,215,245,.28);border-radius:50%;
 box-shadow:0 0 0 24px rgba(131,181,235,.07),0 0 0 48px rgba(131,181,235,.045);
}
.app-kicker {color:#9cc8f4;text-transform:uppercase;letter-spacing:.17em;font-size:.72rem;font-weight:800;}
.app-hero-title {color:#e5f1ff;font:700 clamp(1.65rem,3vw,2.35rem) 'Space Grotesk',sans-serif;margin:.45rem 0 .55rem;}
.app-hero-copy {color:#b9d7f5;max-width:780px;font-size:.98rem;line-height:1.65;}
.app-pills {display:flex;flex-wrap:wrap;gap:8px;margin-top:16px;}
.app-pill {padding:6px 11px;border-radius:30px;color:#cfe4fb;background:rgba(75,139,208,.20);border:1px solid rgba(131,181,235,.35);font-size:.76rem;font-weight:600;}
[data-testid="stAlert"] {background:rgba(16,43,80,.92);border:1px solid rgba(131,181,235,.3);}
[data-testid="stAlert"] * {color:#cfe4fb!important;}
.stProgress>div>div>div {background:#4b8bd0;}

/* Strict monochrome-blue styling for Streamlit's native widgets */
:root {color-scheme:dark;}
html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
 background:#061329!important; color:#d8eaff!important;
}
[data-testid="stAlert"], [data-testid="stAlert"] > div,
[data-testid="stNotification"], [data-testid="stToast"] {
 background:#102d55!important; border:1px solid #3975b8!important;
}
[data-testid="stAlert"] svg {fill:#8dbcf0!important;color:#8dbcf0!important;}
.stTextInput input, .stTextArea textarea, .stNumberInput input,
[data-baseweb="input"] input, [data-baseweb="textarea"] textarea {
 background:#0b2040!important;color:#dcecff!important;
 border:1px solid #3975b8!important; caret-color:#dcecff!important;
}
[data-baseweb="select"] > div, [data-baseweb="select"] [role="combobox"] {
 background:#0b2040!important;color:#dcecff!important;
 border-color:#3975b8!important;
}
[data-baseweb="popover"], [data-baseweb="menu"],
[data-baseweb="listbox"], [role="listbox"], [role="option"] {
 background:#102d55!important;color:#dcecff!important;
}
[role="option"]:hover, [aria-selected="true"] {background:#1b4d83!important;color:#e5f1ff!important;}
[data-testid="stDataFrame"], [data-testid="stTable"],
[data-testid="stDataFrame"] > div, [data-testid="stTable"] > div {
 background:#0b2040!important;color:#dcecff!important;border-color:#28588d!important;
}
[data-testid="stDataFrame"] iframe {background:#0b2040!important;filter:invert(0)!important;}
table, thead, tbody, tr, th, td {background:#0d2850!important;color:#dcecff!important;border-color:#28588d!important;}
[data-testid="stFileUploader"], [data-testid="stFileUploaderDropzone"],
[data-testid="stFileUploaderDropzone"] section {
 background:#0b2040!important;color:#dcecff!important;border-color:#3975b8!important;
}
[data-testid="stFileUploader"] button {background:#17477c!important;color:#e5f1ff!important;border-color:#5b91ca!important;}
[data-testid="stCheckbox"] label, [data-testid="stRadio"] label,
[data-testid="stToggle"] label {color:#cfe4fb!important;}
[data-testid="stExpander"] summary, [data-testid="stForm"],
[data-testid="stVerticalBlockBorderWrapper"] > div {
 background-color:#0b2040!important;border-color:#28588d!important;
}
[data-testid="stMetric"] {background:linear-gradient(145deg,#123665,#0a1d39)!important;}
[data-testid="stSidebar"] {background:linear-gradient(180deg,#102d55,#07162e)!important;}
[data-testid="stSidebar"] [role="radiogroup"] label {background:#102d55!important;color:#dcecff!important;}
[data-testid="stSidebar"] [role="radiogroup"] label[data-checked="true"] {background:#1b4d83!important;border-color:#75a9df!important;}
.stButton>button, .stDownloadButton>button, [data-testid="stFormSubmitButton"]>button {
 background:linear-gradient(120deg,#17477c,#2864a5)!important;color:#e5f1ff!important;border-color:#5b91ca!important;
}
[data-testid="stStatusWidget"] {background:#102d55!important;color:#dcecff!important;}
.wf-hero {background:linear-gradient(120deg,#102d55,#17477c)!important;border-color:#3975b8!important;}
.wf-card {background:#0d2850!important;border-color:#3975b8!important;color:#dcecff!important;}
.wf-node {background:#123665!important;border-color:#3975b8!important;color:#dcecff!important;}
@media(max-width:700px) {
 .block-container {padding:1.1rem 1rem 2rem;}
 .app-hero {padding:21px 19px;}
 h1 {font-size:1.75rem!important;}
}
</style>
<div class="app-hero">
  <div class="app-kicker">Cybersecurity • Public Key Cryptography</div>
  <div class="app-hero-title">Digital Signature &amp; Certificate Verification</div>
  <div class="app-hero-copy">A practical verification workspace for document signatures, registered signer keys, X.509 certificate checks and multi-stage approvals.</div>
  <div class="app-pills">
    <span class="app-pill">RSA-2048</span><span class="app-pill">RSA-PSS</span>
    <span class="app-pill">SHA-256</span><span class="app-pill">X.509 / PKI</span>
    <span class="app-pill">SQLite Audit History</span>
  </div>
</div>
""", unsafe_allow_html=True)
init_db()
st.markdown("**Verification workspace**  ·  Academic security prototype  ·  Admin-managed signer directory")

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
    "Workflow"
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

elif page == "Workflow":
    st.subheader("Digital Signature Verification Workflow")
    st.caption("Interactive cryptography laboratory | RSA-2048 • RSA-PSS • SHA-256 • X.509 • SQLite")

    st.markdown("""
    <style>
    .wf-hero{padding:20px 22px;border:1px solid rgba(91,145,202,.55);border-radius:14px;
      background:linear-gradient(120deg,rgba(18,54,101,.95),rgba(27,77,131,.92));margin-bottom:14px}
    .wf-kicker{font-size:12px;letter-spacing:1.4px;text-transform:uppercase;opacity:.72}
    .wf-title{font-size:25px;font-weight:700;margin:5px 0 7px}
    .wf-sub{font-size:14px;opacity:.82}
    .wf-card{border:1px solid rgba(91,145,202,.45);border-radius:12px;padding:14px 15px;height:100%;background:#0d2850;color:#dcecff;}
    .wf-num{font-size:12px;letter-spacing:1px;opacity:.7}
    .wf-card h4{font-size:16px;margin:5px 0 7px}
    .wf-card p{font-size:13px;opacity:.82;margin:0}
    .wf-flow{display:flex;flex-wrap:wrap;gap:7px;align-items:center;margin:10px 0 16px}
    .wf-node{padding:8px 11px;border:1px solid rgba(91,145,202,.55);border-radius:9px;font-size:12px;font-weight:600;background:#123665;color:#dcecff}
    .wf-arrow{opacity:.6;font-weight:700}
    </style>
    <div class="wf-hero">
      <div class="wf-kicker">System execution and cryptographic design</div>
      <div class="wf-title">From document upload to trusted verification</div>
      <div class="wf-sub">Follow each operation, inspect the cryptographic method, and execute the real backend functions. A step is marked complete only after its operation succeeds.</div>
    </div>
    <div class="wf-flow">
      <span class="wf-node">01 · Key Generation</span><span class="wf-arrow">→</span>
      <span class="wf-node">02 · Key Registration</span><span class="wf-arrow">→</span>
      <span class="wf-node">03 · SHA-256 Hash</span><span class="wf-arrow">→</span>
      <span class="wf-node">04 · RSA-PSS Signing</span><span class="wf-arrow">→</span>
      <span class="wf-node">05 · Verification</span><span class="wf-arrow">→</span>
      <span class="wf-node">06 · Certificate & Approvals</span>
    </div>
    """, unsafe_allow_html=True)

    overview_cols = st.columns(4)
    overview_cols[0].metric("Public-key algorithm", "RSA-2048")
    overview_cols[1].metric("Signature scheme", "RSA-PSS")
    overview_cols[2].metric("Hash function", "SHA-256")
    overview_cols[3].metric("Backend storage", "SQLite")

    st.markdown("### Cryptographic methods used")
    alg_cols = st.columns(3)
    with alg_cols[0]:
        st.markdown("""
        <div class="wf-card"><div class="wf-num">ASYMMETRIC CRYPTOGRAPHY</div>
        <h4>RSA-2048</h4><p>Generates a mathematically related private/public key pair. The private key creates the signature; the public key verifies it. The private key must remain confidential.</p></div>
        """, unsafe_allow_html=True)
    with alg_cols[1]:
        st.markdown("""
        <div class="wf-card"><div class="wf-num">CRYPTOGRAPHIC HASHING</div>
        <h4>SHA-256</h4><p>Maps document bytes to a fixed 256-bit digest. A document change produces a different digest with overwhelming probability. Hashing is not encryption.</p></div>
        """, unsafe_allow_html=True)
    with alg_cols[2]:
        st.markdown("""
        <div class="wf-card"><div class="wf-num">DIGITAL SIGNATURE</div>
        <h4>RSA-PSS</h4><p>Uses the signer's RSA private key with SHA-256 and probabilistic padding. Verification uses the corresponding public key to check authenticity and integrity.</p></div>
        """, unsafe_allow_html=True)

    with st.expander("Certificate and trust concepts", expanded=False):
        st.markdown("""
        - **X.509 certificate:** A structured identity document that binds a subject to a public key and is signed by an issuer.
        - **Certificate Authority (CA):** An issuer whose certificate is explicitly trusted by the verifier.
        - **Certificate validity:** The current time must fall between the certificate's `notBefore` and `notAfter` dates.
        - **CRL (Certificate Revocation List):** A CA-signed list used to check whether a certificate serial number has been revoked.
        - **Key registry:** This project's SQLite employee directory is an application-managed trust list. It is not itself an X.509 CA or a complete Public Key Infrastructure (PKI).
        - **Important distinction:** A valid digital signature proves that the matching private key signed the document bytes. Identity trust depends on the registered key or a successfully validated certificate.
        """)

    workflow_defaults = {
        "guided_private_key": None, "guided_public_key": None,
        "guided_key_fingerprint": None, "guided_employee_id": None,
        "guided_signed_document_hash": None, "guided_signature": None,
        "guided_verification": None, "guided_certificate_result": None,
    }
    for state_key, default_value in workflow_defaults.items():
        if state_key not in st.session_state:
            st.session_state[state_key] = default_value

    registered_people = get_employees(active_only=True)
    key_ready = st.session_state.guided_public_key is not None
    employee_ready = st.session_state.guided_employee_id is not None and any(
        e["id"] == st.session_state.guided_employee_id for e in registered_people
    )

    st.divider()
    st.markdown("### Run the workflow")
    workflow_doc = st.file_uploader(
        "Upload the document to process", key="guided_workflow_document",
        help="The same uploaded bytes are used for hashing, signing, and verification."
    )
    if workflow_doc is not None:
        current_doc_bytes = workflow_doc.getvalue()
        current_doc_hash = document_sha256(current_doc_bytes)
        doc_col1, doc_col2 = st.columns([1, 2])
        doc_col1.write(f"**File:** {workflow_doc.name}")
        doc_col2.write("**SHA-256 document digest**")
        doc_col2.code(current_doc_hash)
        if st.session_state.guided_signed_document_hash and current_doc_hash != st.session_state.guided_signed_document_hash:
            st.warning("The uploaded document differs from the version that was signed. Verification should fail for this changed file.")
    else:
        current_doc_bytes = None
        current_doc_hash = None
        st.info("Upload a document to enable the signing and verification operations.")

    approvals_now = get_approvals(current_doc_hash) if current_doc_hash else []
    progress_states = [key_ready, employee_ready, st.session_state.guided_signature is not None,
                       st.session_state.guided_verification is True,
                       st.session_state.guided_certificate_result is not None,
                       len(approvals_now) >= 3]
    progress_labels = ["Key pair", "Key registered", "Signed", "Verified", "Certificate", "Approvals"]
    pcols = st.columns(6)
    for col, label, done in zip(pcols, progress_labels, progress_states):
        col.metric(label, "Complete" if done else "Pending")

    with st.container(border=True):
        st.markdown("#### Step 1 — Generate an RSA key pair")
        st.write("**Backend:** `generate_key_pair()` in `crypto_utils.py`")
        st.write("**What happens:** The system creates a 2048-bit RSA private key and its matching public key. The public-key fingerprint is calculated using SHA-256.")
        if st.button("Generate RSA-2048 Key Pair", type="primary", key="guided_generate_keys"):
            try:
                priv_pem, pub_pem, _, key_record = generate_key_pair("Workflow Signer")
                st.session_state.guided_private_key = priv_pem
                st.session_state.guided_public_key = pub_pem
                st.session_state.guided_key_fingerprint = key_record["fingerprint_sha256"]
                st.session_state.guided_employee_id = None
                st.session_state.guided_signature = None
                st.session_state.guided_signed_document_hash = None
                st.session_state.guided_verification = None
                st.session_state.guided_certificate_result = None
                add_activity("WORKFLOW_KEYS_GENERATED", "Workflow", "CREATED", "PENDING",
                             key_record["fingerprint_sha256"], "RSA-2048 key pair generated.")
                st.success("Step 1 completed. The RSA key pair was generated successfully.")
            except Exception as exc:
                st.error(f"Key generation failed: {exc}")
        if key_ready:
            st.success("RSA-2048 key pair available.")
            st.write("**Public-key SHA-256 fingerprint**")
            st.code(st.session_state.guided_key_fingerprint)
            d1, d2 = st.columns(2)
            d1.download_button("Download private key", st.session_state.guided_private_key,
                               "private_key.pem", mime="application/x-pem-file", key="guided_private_download")
            d2.download_button("Download public key", st.session_state.guided_public_key,
                               "public_key.pem", mime="application/x-pem-file", key="guided_public_download")
            st.warning("Keep the private key secret. Never upload it to a public repository or share it with other users.")

    with st.container(border=True):
        st.markdown("#### Step 2 — Register the public key")
        st.write("**Backend:** `public_key_fingerprint()` and `register_employee()` in `database.py`")
        st.write("**What happens:** The administrator authorizes the signer record. The public key, role, and fingerprint are stored in the SQLite `employees` table. The private key is not stored in the registry.")
        admin_password = get_admin_password()
        if not admin_password:
            st.error("ADMIN_PASSWORD is not configured. Set it in Streamlit Secrets to enable key registration.")
        else:
            admin_entry = st.text_input("Administrator password", type="password", key="guided_admin_password")
            signer_name = st.text_input("Signer name", value="Workflow Signer", key="guided_signer_name")
            signer_role = st.text_input("Signer role", value="Employee", key="guided_signer_role")
            if st.button("Register Public Key", disabled=not key_ready, key="guided_register_key"):
                try:
                    if admin_entry != admin_password:
                        raise ValueError("Incorrect administrator password.")
                    if not signer_name.strip() or not signer_role.strip():
                        raise ValueError("Signer name and role are required.")
                    fp = public_key_fingerprint(st.session_state.guided_public_key)
                    register_employee(signer_name.strip(), signer_role.strip(), st.session_state.guided_public_key, fp)
                    matched = [e for e in get_employees(active_only=True) if e["fingerprint"] == fp]
                    if not matched:
                        raise RuntimeError("The key was saved but no active registry record was found.")
                    st.session_state.guided_employee_id = matched[0]["id"]
                    add_activity("WORKFLOW_KEY_REGISTERED", signer_name.strip(), "REGISTERED", "TRUSTED", fp,
                                 f"Registered public key for role {signer_role.strip()}.")
                    st.success("Step 2 completed. The public key is stored in the SQLite employee registry.")
                except Exception as exc:
                    st.error(f"Registration failed: {exc}")
        if employee_ready:
            person = next(e for e in registered_people if e["id"] == st.session_state.guided_employee_id)
            st.success(f"Registry record: {person['name']} | {person['role']} | {person['status']}")

    with st.container(border=True):
        st.markdown("#### Step 3 — Hash and sign the document")
        st.write("**Backend:** `document_sha256()` and `sign_document()` in `crypto_utils.py`")
        st.write("**Algorithm:** SHA-256 creates the document digest. RSA-PSS signs the document bytes using the signer's RSA private key, SHA-256, MGF1(SHA-256), and maximum salt length. The document is not encrypted.")
        sign_ready = current_doc_bytes is not None and key_ready and employee_ready
        if st.button("Create Digital Signature", disabled=not sign_ready, type="primary", key="guided_sign_document"):
            try:
                sig = sign_document(current_doc_bytes, st.session_state.guided_private_key)
                st.session_state.guided_signature = sig
                st.session_state.guided_signed_document_hash = current_doc_hash
                st.session_state.guided_verification = None
                st.session_state.guided_certificate_result = None
                add_activity("WORKFLOW_SIGNED", workflow_doc.name, "SIGNED", "PENDING",
                             st.session_state.guided_key_fingerprint,
                             f"RSA-PSS/SHA-256 signature created for document digest {current_doc_hash}.")
                st.success("Step 3 completed. The digital signature was generated for the uploaded document version.")
            except Exception as exc:
                st.error(f"Signing failed: {exc}")
        if st.session_state.guided_signature is not None:
            st.write(f"**Signature size:** {len(st.session_state.guided_signature)} bytes")
            st.download_button("Download signature file (.sig)", st.session_state.guided_signature,
                               "document.sig", mime="application/octet-stream", key="guided_signature_download")
            st.caption("The signature file can be stored or transferred with the original document.")

    with st.container(border=True):
        st.markdown("#### Step 4 — Verify the digital signature")
        st.write("**Backend:** `verify_signature()` and `evaluate_registered_trust()` in `crypto_utils.py`")
        st.write("**What happens:** The registered public key checks the RSA-PSS signature. The application separately checks that the employee key record is active and matches the signer key.")
        verify_ready = current_doc_bytes is not None and st.session_state.guided_signature is not None and employee_ready
        if st.button("Verify Signature", disabled=not verify_ready, key="guided_verify_signature"):
            try:
                selected_person = next(e for e in get_employees(active_only=True)
                                       if e["id"] == st.session_state.guided_employee_id)
                signature_ok = verify_signature(current_doc_bytes, st.session_state.guided_signature,
                                                selected_person["public_key_pem"])
                trust_result = evaluate_registered_trust(selected_person["public_key_pem"],
                                                         selected_person["public_key_pem"], selected_person["status"])
                same_version = current_doc_hash == st.session_state.guided_signed_document_hash
                overall_ok = signature_ok and trust_result["trusted"] and same_version
                st.session_state.guided_verification = overall_ok
                add_activity("WORKFLOW_VERIFIED", workflow_doc.name,
                             "VALID" if signature_ok else "INVALID",
                             "TRUSTED" if overall_ok else "NOT TRUSTED",
                             selected_person["fingerprint"],
                             "RSA-PSS verification: " + ("PASS" if overall_ok else "FAIL") +
                             f"; document SHA-256: {current_doc_hash}.")
                if overall_ok:
                    st.success("Step 4 completed. Signature is valid, the registered key is active, and the document is unchanged.")
                else:
                    st.error("Verification failed. Check the document version, signature, and registered key status.")
            except Exception as exc:
                st.error(f"Verification failed: {exc}")
        if st.session_state.guided_verification is not None:
            st.metric("Signature verification", "PASS" if st.session_state.guided_verification else "FAIL")

    with st.container(border=True):
        st.markdown("#### Step 5 — Validate an X.509 certificate (optional)")
        st.write("**Backend:** `validate_x509_certificate()` in `certificate_utils.py`")
        st.write("**Checks:** Certificate validity dates, subject and issuer details, public-key match with the registered signer, direct trusted-root signature, CA constraints, and optional CRL signature/freshness/revocation status.")
        cert_upload = st.file_uploader("Signer certificate (.pem, .cer, .der)", type=["pem", "cer", "der"], key="guided_x509_cert")
        ca_upload = st.file_uploader("Trusted root CA certificate (.pem, .cer, .der)", type=["pem", "cer", "der"], key="guided_x509_ca")
        crl_upload = st.file_uploader("Certificate Revocation List (.pem, .crl) — optional", type=["pem", "crl"], key="guided_x509_crl")
        cert_ready = cert_upload is not None and key_ready and employee_ready
        if st.button("Run X.509 Certificate Validation", disabled=not cert_ready, key="guided_validate_x509"):
            try:
                person = next(e for e in get_employees(active_only=True) if e["id"] == st.session_state.guided_employee_id)
                cert_result = validate_x509_certificate(
                    cert_upload.getvalue(), person["public_key_pem"],
                    ca_upload.getvalue() if ca_upload else None,
                    crl_upload.getvalue() if crl_upload else None
                )
                st.session_state.guided_certificate_result = cert_result
                add_activity("WORKFLOW_CERTIFICATE_CHECK", cert_upload.name,
                             cert_result.get("overall_status", "CHECKED"),
                             "TRUSTED" if cert_result.get("overall_status") == "PASS" else "NOT TRUSTED",
                             person["fingerprint"], "X.509 certificate validation executed.")
                if cert_result.get("overall_status") == "PASS":
                    st.success("X.509 certificate validation passed.")
                else:
                    st.warning(f"X.509 result: {cert_result.get('overall_status', 'UNKNOWN')}. Review the individual checks below.")
            except Exception as exc:
                st.error(f"Certificate validation failed: {exc}")
        cert_result = st.session_state.guided_certificate_result
        if cert_result:
            st.write("**Certificate validation result**")
            st.json(cert_result)
        st.caption("Scope limitation: this implementation checks a direct leaf-to-root relationship. It does not build multi-level certificate paths or query OCSP responders.")

    with st.container(border=True):
        st.markdown("#### Step 6 — Record document approvals")
        st.write("**Backend:** `add_approval()` in `database.py`; RSA-PSS signatures are checked before records are saved to the SQLite `approvals` table.")
        st.write("Each approver signs the same document bytes. The uploaded private key must match the selected active employee's registered public key.")
        if current_doc_hash:
            approval_rows = get_approvals(current_doc_hash)
            approval_count = len(approval_rows)
            stage_cols = st.columns(3)
            for idx, col in enumerate(stage_cols, start=1):
                with col:
                    st.markdown(f"**Approval {idx}**")
                    st.success("Recorded" if idx <= approval_count else "Waiting")
                    if idx <= approval_count:
                        st.caption(f"{approval_rows[idx-1]['name']} · {approval_rows[idx-1]['role']}")
            if approval_count >= 3:
                st.success("All three approval records are saved for this document digest.")
            elif st.session_state.guided_verification is not True:
                st.info("Complete Step 4 successfully before recording approvals.")
            elif not registered_people:
                st.warning("No active registered approvers are available.")
            else:
                approver_id = st.selectbox("Select approver", [e["id"] for e in registered_people],
                    format_func=lambda eid: next(f"{e['name']} — {e['role']}" for e in registered_people if e["id"] == eid),
                    key="guided_approver_select")
                approver_private = st.file_uploader("Approver private key (.pem)", type=["pem"], key="guided_approver_private")
                if st.button("Verify and Save Approval", disabled=approver_private is None, key="guided_record_approval"):
                    try:
                        approver = next(e for e in registered_people if e["id"] == approver_id)
                        approval_sig = sign_document(current_doc_bytes, approver_private.getvalue())
                        if not verify_signature(current_doc_bytes, approval_sig, approver["public_key_pem"]):
                            raise ValueError("The private key does not match the selected approver's registered public key.")
                        latest = get_approvals(current_doc_hash)
                        if len(latest) >= 3:
                            raise ValueError("All three approval stages have already been recorded.")
                        add_approval(current_doc_hash, approver["id"], approver["role"], approval_sig)
                        add_activity("WORKFLOW_APPROVED", workflow_doc.name, "VALID", "TRUSTED",
                                     approver["fingerprint"], f"Approval {len(latest)+1} recorded by {approver['name']}.")
                        st.success(f"Approval {len(latest)+1} verified and saved.")
                        st.rerun()
                    except Exception as exc:
                        st.error(f"Approval failed: {exc}")
        else:
            st.info("Upload the document above to enable approval records.")
        st.caption("The current data model records up to three approval entries but does not enforce a fixed Manager → HR → VC role sequence.")

    st.markdown("### Backend activity and architecture")
    live_activities = get_activities(limit=30)
    if live_activities:
        activity_df = pd.DataFrame(live_activities)
        visible_columns = [c for c in ["timestamp", "action", "filename", "signature_status",
                                       "trust_status", "fingerprint", "details"] if c in activity_df.columns]
        st.dataframe(activity_df[visible_columns], use_container_width=True, hide_index=True)
    else:
        st.info("No backend activity has been recorded yet. Complete a workflow step to create the first record.")
    with st.expander("Backend function map"):
        backend_rows = [
            {"Operation": "RSA key generation", "Module": "crypto_utils.py", "Function": "generate_key_pair()"},
            {"Operation": "SHA-256 fingerprint and document digest", "Module": "crypto_utils.py", "Function": "public_key_fingerprint() / document_sha256()"},
            {"Operation": "Employee key registration", "Module": "database.py", "Function": "register_employee() → employees"},
            {"Operation": "RSA-PSS signing", "Module": "crypto_utils.py", "Function": "sign_document()"},
            {"Operation": "RSA-PSS verification", "Module": "crypto_utils.py", "Function": "verify_signature()"},
            {"Operation": "X.509 and CRL validation", "Module": "certificate_utils.py", "Function": "validate_x509_certificate()"},
            {"Operation": "Approval persistence", "Module": "database.py", "Function": "add_approval() → approvals"},
            {"Operation": "Audit trail", "Module": "database.py", "Function": "add_activity() → activity"},
        ]
        st.dataframe(pd.DataFrame(backend_rows), use_container_width=True, hide_index=True)
    st.info("Security scope: this is an academic prototype. It is not a production PKI, does not encrypt documents, and does not provide multi-level certificate path building or OCSP. Protect private keys and use test documents only.")

