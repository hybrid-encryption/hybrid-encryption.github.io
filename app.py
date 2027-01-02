"""Browser demo. Run: streamlit run app.py"""
import streamlit as st

import hybrid

st.set_page_config(page_title="Hybrid Encryption: AES + RSA")
st.markdown("""
<style>
[data-testid="stSidebar"] {background:#141C2C; border-right:1px solid #2A364F;}
.hero h1 {margin:0; padding:0; font-size:2.3rem;}
.hero h1 span, .card b {color:#9BEA12;}
.hero p {color:#8C9BB5; border-bottom:1px solid #2A364F; padding-bottom:1rem;}
.cards {display:flex; gap:12px; margin-bottom:1rem; flex-wrap:wrap;}
.card {flex:1; min-width:150px; background:#182134; border:1px solid #2A364F;
       border-radius:10px; padding:14px 16px;}
.card small {color:#C5D0E3;}
.card b {display:block; font-size:1.5rem;}
.stButton button, .stDownloadButton button
    {border:1px solid #9BEA12; color:#9BEA12; background:transparent;}
.stButton button:hover, .stDownloadButton button:hover
    {background:#9BEA12; color:#111826;}
</style>
<div class="hero">
  <h1><span>Hybrid</span> Encryption</h1>
  <p>AES for the file &middot; RSA for the key &middot; Tamper detection</p>
</div>
<div class="cards">
  <div class="card"><small>File cipher</small><b>AES-256</b></div>
  <div class="card"><small>Key protection</small><b>RSA-3072</b></div>
  <div class="card"><small>Integrity check</small><b>GCM tag</b></div>
</div>
""", unsafe_allow_html=True)

@st.dialog("Help")
def show_help():
    st.markdown("""
**How it works**
1. The receiver creates a public and a private key.
2. The sender encrypts a file with the public key.
3. The receiver decrypts it with the private key.
4. If anyone changes the package, it is rejected.

**Using the app**
- **Receiver keys:** enter a passphrase, generate keys and download both.
- **Sender:** upload the public key, choose a file or type a message, then download the package.
- **Receiver:** upload the package and private key, enter the passphrase and decrypt.
- **Tamper test:** download a changed package and try to decrypt it. It should fail.

**Problems?**
- Check that you used the matching private key and passphrase.
- Never share your private key. Only the public key is safe to send.
""")


@st.dialog("About this app")
def show_about():
    st.markdown("""
**Hybrid Encryption** protects a file using two algorithms together.
**AES-256-GCM** encrypts the file quickly and detects changes.
**RSA-3072** protects the AES key, so no secret has to be shared in advance.

Built with Python, the `cryptography` library and Streamlit as a course project
on cryptographic algorithms and their practical applications.

It is a learning project. It does not verify who sent a file.
""")


with st.sidebar:
    st.subheader("Menu")
    if st.button("Help", icon=":material/help:", use_container_width=True):
        show_help()
    if st.button("About", icon=":material/info:", use_container_width=True):
        show_about()

keys_tab, send_tab, receive_tab, attack_tab = st.tabs(
    ["1. Receiver keys", "2. Sender", "3. Receiver", "4. Tamper test"])

with keys_tab:
    pw = st.text_input("Passphrase to protect the private key", type="password")
    if st.button("Generate RSA-3072 keys"):
        if pw:
            st.session_state.keypair = hybrid.generate_keys(pw)
        else:
            st.error("Enter a passphrase first.")
    if "keypair" in st.session_state:
        private_pem, public_pem = st.session_state.keypair
        st.success("Keys created. Share only the public key.")
        st.code(hybrid.fingerprint(public_pem))
        st.download_button("Download public key", public_pem, "public.pem")
        st.download_button("Download private key", private_pem, "private.pem")

with send_tab:
    pub = st.file_uploader("Receiver's public key", type="pem", key="pub")
    kind = st.radio("What do you want to encrypt?", ["File", "Message"],
                    horizontal=True)
    content, name = None, ""
    if kind == "File":
        doc = st.file_uploader("File to encrypt", key="doc")
        if doc:
            content, name = doc.getvalue(), doc.name
    else:
        text = st.text_area("Secret message")
        if text:
            content, name = text.encode(), "message.txt"
    if pub and content is not None:
        try:
            public_pem = pub.getvalue()
            st.write("Check this fingerprint with the receiver:")
            st.code(hybrid.fingerprint(public_pem))
            package = hybrid.encrypt(content, name, public_pem)
            _, wrapped, nonce, cipher = hybrid.split_package(package)
            st.write(f"Wrapped AES key ({len(wrapped)} bytes), first 32 shown:")
            st.code(wrapped[:32].hex())
            st.write("Encrypted data, first 32 bytes:")
            st.code(cipher[:32].hex())
            st.download_button("Download encrypted package", package,
                               name + ".hyb")
        except ValueError:
            st.error("That is not a valid public key.")

with receive_tab:
    pkg = st.file_uploader("Encrypted package", type="hyb", key="pkg")
    priv = st.file_uploader("Your private key", type="pem", key="priv")
    pw2 = st.text_input("Passphrase", type="password", key="pw2")
    if st.button("Decrypt") and pkg and priv:
        try:
            name, data = hybrid.decrypt(pkg.getvalue(), priv.getvalue(), pw2)
            st.success(f"Recovered {name}. Integrity check passed.")
            if name == "message.txt":
                st.write("Decrypted message:")
                st.code(data.decode(errors="replace"), language=None)
            st.download_button("Download original file", data, name)
        except hybrid.DecryptionError as e:
            st.error(str(e))

with attack_tab:
    victim = st.file_uploader("Encrypted package", type="hyb", key="victim")
    if victim:
        raw = victim.getvalue()
        changed = raw[:-1] + bytes([raw[-1] ^ 1])
        st.write("We flipped one bit. Download it and try decrypting it in tab 3.")
        st.download_button("Download tampered package", changed, "tampered.hyb")
