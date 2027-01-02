"""Terminal program. Run: python cli.py"""
import getpass
import os

import hybrid


def ask_path(question, default=""):
    hint = f" [{default}]" if default else ""
    answer = input(f"{question}{hint}: ").strip().strip("'\"")
    return os.path.expanduser(answer or default)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def save(path, data):
    """Write a new file. An existing file is never overwritten."""
    folder, name = os.path.split(path)
    stem, ext = os.path.splitext(name)
    number = 1
    while os.path.exists(path):
        number += 1
        path = os.path.join(folder, f"{stem}_{number}{ext}")
    with open(path, "wb") as f:
        f.write(data)
    print("Saved:", path)


def make_keys():
    passphrase = getpass.getpass("New passphrase (hidden while typing): ")
    if passphrase != getpass.getpass("Repeat passphrase: "):
        print("The passphrases do not match.")
        return
    private_pem, public_pem = hybrid.generate_keys(passphrase)
    save("private.pem", private_pem)
    save("public.pem", public_pem)
    print("Fingerprint:", hybrid.fingerprint(public_pem))


def encrypt_file():
    source = ask_path("File to encrypt")
    public_pem = read(ask_path("Receiver's public key", "public.pem"))
    package = hybrid.encrypt(read(source), source, public_pem)
    print("Fingerprint:", hybrid.fingerprint(public_pem))
    save(source + ".hyb", package)


def encrypt_message():
    message = input("Type your secret message: ")
    if not message:
        print("The message is empty.")
        return
    public_pem = read(ask_path("Receiver's public key", "public.pem"))
    package = hybrid.encrypt(message.encode(), "message.txt", public_pem)
    print("Fingerprint:", hybrid.fingerprint(public_pem))
    save("message.hyb", package)


def decrypt_file():
    package = read(ask_path("Encrypted .hyb file"))
    private_pem = read(ask_path("Your private key", "private.pem"))
    passphrase = getpass.getpass("Passphrase: ")
    name, data = hybrid.decrypt(package, private_pem, passphrase)
    print("Integrity check passed.")
    if name == "message.txt":
        print("\nDecrypted message:", data.decode(errors="replace"))
    save("decrypted_" + name, data)


def tamper_file():
    source = ask_path("Encrypted .hyb file")
    package = read(source)
    hybrid.split_package(package)        # make sure it is a real package
    changed = package[:-1] + bytes([package[-1] ^ 1])
    save("tampered.hyb", changed)
    print("One bit was changed. Try decrypting tampered.hyb (option 3).")


def main():
    actions = {"1": make_keys, "2": encrypt_file,
               "3": decrypt_file, "4": tamper_file,
               "5": encrypt_message}
    while True:
        print("\n=== Hybrid Encryption (AES-256 + RSA-3072) ===\n"
              "1. Create receiver keys\n2. Encrypt a file\n"
              "3. Decrypt a file\n4. Tamper test\n"
              "5. Encrypt a message\n6. Exit")
        try:
            choice = input("Choose 1-6: ").strip()
            if choice == "6":
                break
            if choice in actions:
                actions[choice]()
            else:
                print("Please enter a number from 1 to 6.")
        except (KeyboardInterrupt, EOFError):
            print()
            break
        except (hybrid.DecryptionError, ValueError, OSError) as error:
            print("Error:", error)


if __name__ == "__main__":
    main()
