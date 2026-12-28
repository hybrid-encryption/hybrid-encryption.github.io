"""Browser demo. Run: streamlit run app.py"""
import streamlit as st

import hybrid

st.set_page_config(page_title="Hybrid Encryption: AES + RSA")
st.title("Hybrid Encryption: AES + RSA")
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
    doc = st.file_uploader("File to encrypt", key="doc")
    if pub and doc:
        try:
            public_pem = pub.getvalue()
            st.write("Check this fingerprint with the receiver:")
            st.code(hybrid.fingerprint(public_pem))
            package = hybrid.encrypt(doc.getvalue(), doc.name, public_pem)
            _, wrapped, nonce, cipher = hybrid.split_package(package)
            st.write(f"Wrapped AES key ({len(wrapped)} bytes), first 32 shown:")
            st.code(wrapped[:32].hex())
            st.write("Encrypted data, first 32 bytes:")
            st.code(cipher[:32].hex())
            st.download_button("Download encrypted package", package,
                               doc.name + ".hyb")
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
