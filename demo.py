"""Terminal demo (backup if the browser demo fails). Run: python demo.py"""
import os
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import hybrid

message = b"Meet at the library at 5 PM. Bring the project report."
print("Original message:", message.decode())

private_pem, public_pem = hybrid.generate_keys("demo-passphrase")
print("\n[Receiver] Key fingerprint:", hybrid.fingerprint(public_pem))

package = hybrid.encrypt(message, "note.txt", public_pem)
_, wrapped, nonce, ciphertext = hybrid.split_package(package)
print("[Sender]   Wrapped AES key:", wrapped[:24].hex(), f"... ({len(wrapped)} bytes)")
print("[Sender]   Nonce:          ", nonce.hex())
print("[Sender]   Ciphertext:     ", ciphertext[:24].hex(), "...")

name, data = hybrid.decrypt(package, private_pem, "demo-passphrase")
print(f"[Receiver] Recovered {name}:", data.decode())
assert data == message


def attack(label, pkg, key):
    try:
        hybrid.decrypt(pkg, key, "demo-passphrase")
        print(label, "-> decrypted (should not happen)")
    except hybrid.DecryptionError as e:
        print(label, "->", e)


print()
tampered = package[:-1] + bytes([package[-1] ^ 1])
attack("Attack 1: one bit changed  ", tampered, private_pem)
other_private, _ = hybrid.generate_keys("demo-passphrase")
attack("Attack 2: wrong private key", package, other_private)

# Speed: why not use RSA for everything?
big = os.urandom(10 * 1024 * 1024)
aes = AESGCM(AESGCM.generate_key(256))
t = time.perf_counter()
aes.encrypt(os.urandom(12), big, None)
aes_time = time.perf_counter() - t

public_key = serialization.load_pem_public_key(public_pem)
chunk = 3072 // 8 - 2 * 32 - 2          # max bytes per RSA-OAEP operation
runs = 500
t = time.perf_counter()
for _ in range(runs):
    public_key.encrypt(big[:chunk], hybrid._oaep())
rsa_time = (time.perf_counter() - t) / runs * (len(big) / chunk)

print(f"\nEncrypting 10 MB:  AES = {aes_time:.3f} s   "
      f"RSA only (estimated) = {rsa_time:.1f} s")
print(f"RSA can take at most {chunk} bytes per operation.")
