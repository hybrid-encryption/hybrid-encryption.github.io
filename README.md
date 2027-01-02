# Hybrid Cryptography with AES and RSA

A file is encrypted with AES-256-GCM, and the AES key is encrypted with the
receiver's RSA-3072 public key (OAEP, SHA-256). Only the receiver's private key
can open the package, and any change to the package is detected.

## Setup (Python 3.9+, internet needed once)
Open a terminal in the project folder.

**Windows (PowerShell)**

    py -m venv .venv
    .venv\Scripts\python -m pip install -r requirements.txt

**Linux / macOS**

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt

## Run and test
Linux / macOS commands are shown. On Windows, replace `.venv/bin/python`
with `.venv\Scripts\python`.

    .venv/bin/python -m pytest              # automated tests
    .venv/bin/python cli.py                 # terminal program: your own files
    .venv/bin/python demo.py                # terminal demo, attacks, speed
    .venv/bin/python -m streamlit run app.py   # browser app

The browser app opens at http://localhost:8501. Stop it with Ctrl+C.

## Online version
https://hybrid-encryption.github.io/

## Try the browser app
1. **Receiver keys:** enter a passphrase, generate keys, download both.
2. **Sender:** upload the public key and any file, download the package.
3. **Receiver:** upload the package and private key, enter the passphrase, decrypt.
4. **Tamper test:** upload the package, download the changed copy, and decrypt it
   in tab 3. It must be rejected.

## Files
| File | Purpose |
|---|---|
| `hybrid.py` | Key generation, encryption, decryption |
| `app.py` | Browser interface |
| `cli.py` | Terminal menu for your own files and messages |
| `demo.py` | Terminal demonstration |
| `test_hybrid.py` | Automated tests |

## How it works
Sender: new AES key and nonce, encrypt the file or message with AES, encrypt the AES key
with the public key, and put both in one package. Receiver: recover the AES key
with the private key, then check and decrypt the file.

## Limitations
The sender is not authenticated (a digital signature would fix this), and the
whole file is loaded into memory.
