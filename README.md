# Hybrid Cryptography with AES and RSA

## Run it (Python 3.9+)
    pip install -r requirements.txt
    python demo.py            # terminal demo
    streamlit run app.py      # browser demo
    python -m pytest          # tests

## How it works (explain this to the group)
Idea: the file goes in a box locked with a fast key (AES). That key is then locked
with the receiver's padlock (RSA public key). Only the receiver can open the padlock.

Sender: new AES key -> encrypt file with AES -> encrypt AES key with public key -> send both.
Receiver: decrypt AES key with private key -> decrypt file with AES.

## Terms
- **AES-256-GCM**: symmetric cipher; also detects any change to the data.
- **RSA-OAEP**: public-key encryption with safe randomized padding.
- **Nonce**: value that must never repeat with the same key. Not secret.
- **Fingerprint**: short hash of a public key, used to check it was not swapped.

## Limitation
The receiver cannot tell who sent the file, because anyone can use a public key.
A digital signature would solve this.

## Likely questions
- *Why not only RSA?* Slow, and limited to 318 bytes per operation with our settings.
- *Why not only AES?* Both sides would need the same secret key in advance.
- *Is the AES key sent openly?* No, only in encrypted form.
- *Why a new AES key each time?* One leaked key then exposes only one package.
