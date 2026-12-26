import streamlit as st

from analyzer import analyze, check_link
from explain import explain
from email_checks import analyze_eml, read_image, verdict

st.set_page_config(page_title="PhishGuard", page_icon="🛡️")
st.title("Is this email safe?")
st.write("Upload an email file or screenshot, or paste the text. Links are never opened.")

upload_tab, paste_tab = st.tabs(["Upload", "Paste text"])
upload = upload_tab.file_uploader("Email (.eml) or screenshot", type=["eml", "png", "jpg", "jpeg"])
pasted = paste_tab.text_area("Email text", height=220)

if st.button("Check email", type="primary"):
    findings, auth, files, readable = [], {}, [], True
    try:
        if upload and upload.name.lower().endswith(".eml"):
            findings, auth, files = analyze_eml(upload.getvalue())
        elif upload:
            text, qr_links = read_image(upload.getvalue())
            readable = bool(text.strip() or qr_links)
            findings = analyze(text)[2]
            for link in qr_links:
                findings += [(0, f"QR code points to: {link}")] + check_link(link)
            st.info("Screenshots hide headers and real link targets. Upload the .eml file for a fuller check.")
        elif pasted.strip():
            findings = analyze(pasted)[2]
        else:
            readable = False
    except Exception as error:
        st.error(f"Could not read this input: {error}")
        st.stop()

    if not readable:
        st.warning("No readable content. Add a clear screenshot, an .eml file or some text.")
        st.stop()

    score, label, findings = verdict(findings)
    show = {"High risk": st.error, "Suspicious": st.warning}.get(label, st.info)
    show(f"{label} ({score}/100)")
    for points, reason in findings:
        st.text(f"+{points}  {reason}")
    if auth:
        st.subheader("Sender authentication")
        st.table(auth)
    if files:
        st.subheader("Attachments")
        for item in files:
            st.text(f"{item['name']}\nSHA-256: {item['sha256']}")
        st.caption("Search a hash on virustotal.com to see if the file is known to be harmful.")
    st.caption("This is a risk estimate, not proof that an email is real. "
               "If unsure, contact the sender through their official website or app.")
    st.subheader("What this means")
    advice = {
        "High risk": "This looks very likely to be phishing. Do not click, reply, scan or open anything.",
        "Suspicious": "Be careful. Check with the company through its official app or website first.",
    }.get(label, "We found no strong warning signs, but that does not prove it is safe.")
    st.markdown(f"**{advice}**")
    for line in explain(findings):
        st.markdown(f"- {line}")
    if label != "No strong warning signs":
        st.markdown("Already clicked or typed your details? Change your password and call your bank "
                    "now. In Malaysia, call the National Scam Response Centre on **997**.")
    report = "\n".join(explain(findings) + [f"{label} ({score}/100)"] + [f"+{p} {r}" for p, r in findings]
                       + [f"{k}: {v}" for k, v in auth.items()]
                       + [f"{f['name']} {f['sha256']}" for f in files])
    st.download_button("Download report", report, "phishguard_report.txt")
