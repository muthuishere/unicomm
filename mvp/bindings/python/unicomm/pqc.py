"""Post-quantum primitives for Python: ML-KEM, ML-DSA, AES-256-GCM and a hybrid sealed box.

All cryptography runs inside the UniComm Rust core (aws-lc-rs); this module only calls uni_pqc_json.
PROTOTYPE: not audited. Binary values are bytes (base64 on the wire). Errors raise PqcError with a stable code:
BAD_INPUT, BAD_KEY, AUTH_FAILED, CRYPTO (LIBRARY if the native core is missing or too old).

    from unicomm import pqc
    kp = pqc.keygen("ml-kem-1024+x25519")
    sealed = pqc.box_encrypt(kp.public, b"hello")
    assert pqc.box_decrypt(kp.private, sealed) == b"hello"
"""
from __future__ import annotations

import base64
import ctypes
import json as _json
from dataclasses import dataclass
from typing import Any, Optional

from . import LibraryError, _load, _take

__all__ = ["KeyPair", "PqcError", "algorithms", "keygen", "new_aes_key", "kem_encapsulate", "kem_decapsulate",
           "sign", "verify", "aes_seal", "aes_open", "box_encrypt", "box_decrypt",
           "MLKEM768", "MLKEM1024", "MLKEM1024_X25519", "MLDSA65", "MLDSA87"]

MLKEM768 = "ml-kem-768"
MLKEM1024 = "ml-kem-1024"
MLKEM1024_X25519 = "ml-kem-1024+x25519"  # sealed box only
MLDSA65 = "ml-dsa-65"
MLDSA87 = "ml-dsa-87"


class PqcError(Exception):
    """code is one of BAD_INPUT, BAD_KEY, AUTH_FAILED, CRYPTO; hint says how to fix it."""

    def __init__(self, code: str, message: str, hint: str = ""):
        super().__init__(f"{code}: {message}" + (f" (hint: {hint})" if hint else ""))
        self.code, self.message, self.hint = code, message, hint


@dataclass(frozen=True)
class KeyPair:
    alg: str
    public: bytes
    private: bytes  # ML-DSA: PKCS#8 DER (seed form); ML-KEM: FIPS 203 decapsulation key


def _fn() -> Any:
    lib = _load()
    if not hasattr(lib, "uni_pqc_json"):
        raise LibraryError("native core has no uni_pqc_json", "rebuild the core: cargo build --release in mvp/")
    lib.uni_pqc_json.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.uni_pqc_json.restype = ctypes.c_int32
    return lib


def _call(op: dict[str, Any]) -> dict[str, Any]:
    lib = _fn()
    out = ctypes.c_void_p()
    lib.uni_pqc_json(_json.dumps(op).encode(), ctypes.byref(out))
    r = _json.loads(_take(lib, out.value) or '{"ok":false,"error_code":"CRYPTO","error":"empty reply"}')
    if not r.get("ok"):
        raise PqcError(r.get("error_code", "CRYPTO"), r.get("error", "failed"), r.get("hint", ""))
    return r


def _b(x: bytes) -> str:
    return base64.b64encode(x).decode()


def _d(r: dict[str, Any], k: str) -> bytes:
    return base64.b64decode(r[k])


def algorithms() -> list[dict[str, Any]]:
    """Every algorithm with its sizes, standard and CNSA 2.0 status."""
    return _call({"op": "algorithms"})["algorithms"]


def keygen(alg: str) -> KeyPair:
    """alg: ml-kem-768, ml-kem-1024, ml-kem-1024+x25519, ml-dsa-65 or ml-dsa-87."""
    r = _call({"op": "keygen", "alg": alg})
    return KeyPair(r["alg"], _d(r, "public_key"), _d(r, "private_key"))


def new_aes_key() -> bytes:
    """32 random bytes for aes_seal / aes_open."""
    return _d(_call({"op": "keygen", "alg": "aes-256-gcm"}), "key")


def kem_encapsulate(alg: str, public_key: bytes) -> tuple[bytes, bytes]:
    """Returns (ciphertext, shared_secret)."""
    r = _call({"op": "encapsulate", "alg": alg, "public_key": _b(public_key)})
    return _d(r, "ciphertext"), _d(r, "shared_secret")


def kem_decapsulate(alg: str, private_key: bytes, ciphertext: bytes) -> bytes:
    """ML-KEM uses implicit rejection: a modified ciphertext gives a different secret, not an error."""
    return _d(_call({"op": "decapsulate", "alg": alg, "private_key": _b(private_key), "ciphertext": _b(ciphertext)}), "shared_secret")


def sign(alg: str, private_key: bytes, message: bytes) -> bytes:
    """ML-DSA (FIPS 204 pure mode, empty context)."""
    return _d(_call({"op": "sign", "alg": alg, "private_key": _b(private_key), "message": _b(message)}), "signature")


def verify(alg: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True/False for a well-formed key; PqcError(BAD_KEY) for a malformed public key."""
    return bool(_call({"op": "verify", "alg": alg, "public_key": _b(public_key), "message": _b(message), "signature": _b(signature)})["valid"])


def aes_seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM, random nonce. Returns nonce || ciphertext || tag."""
    return _d(_call({"op": "aead_seal", "key": _b(key), "plaintext": _b(plaintext), "aad": _b(aad)}), "sealed")


def aes_open(key: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _d(_call({"op": "aead_open", "key": _b(key), "sealed": _b(sealed), "aad": _b(aad)}), "plaintext")


def box_encrypt(public_key: bytes, plaintext: bytes, aad: bytes = b"", alg: Optional[str] = None) -> bytes:
    """Seal to a recipient PUBLIC key (ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM). alg must match the key
    (default ml-kem-1024+x25519)."""
    op: dict[str, Any] = {"op": "box_seal", "public_key": _b(public_key), "plaintext": _b(plaintext), "aad": _b(aad)}
    if alg:
        op["alg"] = alg
    return _d(_call(op), "sealed")


def box_decrypt(private_key: bytes, sealed: bytes, aad: bytes = b"") -> bytes:
    return _d(_call({"op": "box_open", "private_key": _b(private_key), "sealed": _b(sealed), "aad": _b(aad)}), "plaintext")
