"""Smoke test for unicomm.pqc. Run: python3 test_pqc.py (or pytest). Needs the native core: cargo build --release in mvp/."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from unicomm import pqc  # noqa: E402


def expect(code, fn, *a):
    try:
        fn(*a)
    except pqc.PqcError as e:
        assert e.code == code, (e.code, code)
        return
    raise AssertionError("expected PqcError " + code)


def test_kem():
    for alg in (pqc.MLKEM768, pqc.MLKEM1024):
        kp = pqc.keygen(alg)
        ct, ss = pqc.kem_encapsulate(alg, kp.public)
        assert pqc.kem_decapsulate(alg, kp.private, ct) == ss and len(ss) == 32
    expect("BAD_KEY", pqc.kem_encapsulate, pqc.MLKEM1024, pqc.keygen(pqc.MLKEM768).public)


def test_sign():
    for alg in (pqc.MLDSA65, pqc.MLDSA87):
        kp = pqc.keygen(alg)
        sig = pqc.sign(alg, kp.private, b"hello")
        assert pqc.verify(alg, kp.public, b"hello", sig) is True
        assert pqc.verify(alg, kp.public, b"hellp", sig) is False
    expect("BAD_KEY", pqc.verify, pqc.MLDSA87, b"\x01", b"", b"")


def test_aes():
    k = pqc.new_aes_key()
    s = pqc.aes_seal(k, b"secret", b"ctx")
    assert pqc.aes_open(k, s, b"ctx") == b"secret"
    expect("AUTH_FAILED", pqc.aes_open, k, s, b"other")


def test_box():
    for alg in (pqc.MLKEM1024, pqc.MLKEM1024_X25519):
        kp = pqc.keygen(alg)
        s = pqc.box_encrypt(kp.public, b"hi there", b"a", alg=alg)
        assert pqc.box_decrypt(kp.private, s, b"a") == b"hi there"
        expect("AUTH_FAILED", pqc.box_decrypt, kp.private, s, b"b")
        expect("AUTH_FAILED", pqc.box_decrypt, kp.private, s[:-1] + bytes([s[-1] ^ 1]), b"a")


def test_algorithms():
    assert len(pqc.algorithms()) >= 6


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
