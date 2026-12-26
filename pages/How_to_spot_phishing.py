import streamlit as st

st.title("How to spot a fake email")
st.write("Phishing is a fake message that tries to trick you into giving away money, "
         "passwords or personal details.")

st.header("Warning signs")
st.markdown("""
- **It rushes or scares you.** "Your account closes today!" Stop and think first.
- **The sender address looks odd.** Check the address itself, not just the name.
- **The link goes somewhere else.** On a computer, rest your mouse on it without clicking. On a phone, press and hold carefully, or just don't use it.
- **It asks for secrets.** Never give a password, PIN, OTP or TAC through an email link.
- **It is too good to be true.** Surprise prizes, refunds and expiring points are common bait.
- **It has an unexpected file or QR code.** Don't open or scan it.
""")

st.header("What to do")
st.markdown("""
1. Don't click, reply or forward it to friends.
2. Contact the company using its official app, website or the number on your card.
3. Report it as phishing in your email app, then delete it.
""")

st.header("If you already clicked")
st.markdown("Change your password, contact your bank right away and, in Malaysia, "
            "call the National Scam Response Centre on **997**.")
st.caption("Good spelling does not mean an email is real. AI can write very convincing fakes.")
