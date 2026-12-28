"""Run: python -m pytest"""
import pytest

import hybrid

PW = "test-pass"
PRIVATE, PUBLIC = hybrid.generate_keys(PW)


@pytest.mark.parametrize("data", [b"", b"hello", bytes(range(256)) * 4000])
def test_round_trip(data):
    pkg = hybrid.encrypt(data, "file.bin", PUBLIC)
    assert hybrid.decrypt(pkg, PRIVATE, PW) == ("file.bin", data)


@pytest.mark.parametrize("pos", [0, 5, 10, 395, -20, -1])
def test_tampering_detected(pos):
    pkg = bytearray(hybrid.encrypt(b"secret data here", "a.txt", PUBLIC))
    pkg[pos] ^= 1
    with pytest.raises(hybrid.DecryptionError):
        hybrid.decrypt(bytes(pkg), PRIVATE, PW)


def test_wrong_key_and_passphrase():
    pkg = hybrid.encrypt(b"x", "a.txt", PUBLIC)
    other, _ = hybrid.generate_keys(PW)
    for key, pw in [(other, PW), (PRIVATE, "bad"), (PRIVATE, "")]:
        with pytest.raises(hybrid.DecryptionError):
            hybrid.decrypt(pkg, key, pw)


def test_same_file_encrypts_differently():
    assert hybrid.encrypt(b"x", "a", PUBLIC) != hybrid.encrypt(b"x", "a", PUBLIC)
