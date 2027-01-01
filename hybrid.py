"""Hybrid encryption: AES-256-GCM for the data, RSA-3072-OAEP for the AES key.

Package layout (one file holding everything the receiver needs):
    MAGIC (4) | wrapped-key length (2) | wrapped AES key | nonce (12) | ciphertext + tag (16)
"""
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"HYB1"
NONCE_SIZE = 12
TAG_SIZE = 16


class DecryptionError(Exception):
    """Wrong private key, or the package was damaged or changed."""


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


def generate_keys(passphrase: str):
    """Receiver: create an RSA key pair. Returns (private_pem, public_pem)."""
    if not passphrase:
        raise ValueError("A passphrase is required to protect the private key.")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase.encode()))
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    return private_pem, public_pem


def fingerprint(public_pem: bytes) -> str:
    """Short ID of a public key. Compare it by phone or in person."""
    der = serialization.load_pem_public_key(public_pem).public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    h = digest.finalize().hex()[:32].upper()
    return " ".join(h[i:i + 4] for i in range(0, len(h), 4))


def encrypt(data: bytes, filename: str, public_pem: bytes) -> bytes:
    """Sender: encrypt a file for the owner of public_pem."""
    public_key = serialization.load_pem_public_key(public_pem)
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("The public key must be an RSA key.")

    # 1. Fresh random AES key and nonce for every package
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)

    # 2. Lock the AES key with the receiver's RSA public key
    wrapped_key = public_key.encrypt(aes_key, _oaep())

    # 3. Encrypt the file with AES. The header is authenticated as well.
    header = MAGIC + struct.pack(">H", len(wrapped_key)) + wrapped_key + nonce
    name = os.path.basename(filename).encode()
    plaintext = struct.pack(">H", len(name)) + name + data
    return header + AESGCM(aes_key).encrypt(nonce, plaintext, header)


def split_package(package: bytes):
    """Return (header, wrapped_key, nonce, ciphertext_with_tag)."""
    if len(package) < 6 or package[:4] != MAGIC:
        raise DecryptionError("This is not a valid encrypted package.")
    key_len = struct.unpack(">H", package[4:6])[0]
    header_len = 6 + key_len + NONCE_SIZE
    if len(package) < header_len + TAG_SIZE:
        raise DecryptionError("The package is incomplete.")
    return (package[:header_len], package[6:6 + key_len],
            package[6 + key_len:header_len], package[header_len:])


def decrypt(package: bytes, private_pem: bytes, passphrase: str):
    """Receiver: recover (filename, data)."""
    header, wrapped_key, nonce, ciphertext = split_package(package)
    try:
        private_key = serialization.load_pem_private_key(
            private_pem, password=passphrase.encode())
    except (ValueError, TypeError):
        raise DecryptionError("Wrong passphrase or invalid private key file.")
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise DecryptionError("The private key must be an RSA key.")
    try:
        # 1. Recover the AES key  2. Decrypt and check integrity
        aes_key = private_key.decrypt(wrapped_key, _oaep())
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, header)
    except (ValueError, InvalidTag):
        raise DecryptionError("Decryption failed: wrong key or package was changed.")
    n = struct.unpack(">H", plaintext[:2])[0]
    return os.path.basename(plaintext[2:2 + n].decode()), plaintext[2 + n:]
