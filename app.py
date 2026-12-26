import streamlit as st
from analyzer import analyze

st.title("PhishGuard")
email = st.text_area("Paste the email text, including any links", height=250)

if st.button("Check email"):
    if not email.strip():
        st.info("Paste an email first.")
    else:
        score, verdict, findings = analyze(email)
        show = {"High risk": st.error, "Suspicious": st.warning, "Low risk": st.success}[verdict]
        show(f"{verdict} ({score}/100)")
        for points, reason in findings:
            st.text(f"+{points}  {reason}")
        st.caption("A low score does not prove an email is safe.")
