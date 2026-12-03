"""UniComm: a post-quantum-only HTTPS client for Python.

Every request is TLS 1.3 with a post-quantum hybrid key exchange. There is no
switch to turn that off; classical-only peers raise PQRequiredError.

    import unicomm
    r = unicomm.get("https://example.com/")
    print(r.status, r.key_exchange, r.text())
"""
from __future__ import annotations

import ctypes
import json as _json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Mapping, Optional

__all__ = [
    "Client", "Response", "VersionInfo", "get", "post", "request", "version",
    "UniCommError", "PQRequiredError", "TLSHandshakeError", "CertUntrustedError",
    "TimeoutError", "BadInputError", "ConnectError", "HTTPError", "LibraryError",
]
__version__ = "0.2.0"

Profile = Literal["default", "cnsa2"]


class UniCommError(Exception):
    """Base class. code is the stable error code, hint says how to fix it."""

    code = "HTTP"

    def __init__(self, message: str, hint: str = "", code: Optional[str] = None):
        super().__init__(message)
        self.message = message
        self.hint = hint
        if code:
            self.code = code

    def __str__(self) -> str:
        return f"{self.code}: {self.message}" + (f" (hint: {self.hint})" if self.hint else "")


class PQRequiredError(UniCommError): code = "PQ_REQUIRED"
class TLSHandshakeError(UniCommError): code = "TLS_HANDSHAKE"
class CertUntrustedError(UniCommError): code = "CERT_UNTRUSTED"
class TimeoutError(UniCommError): code = "TIMEOUT"  # noqa: A001
class BadInputError(UniCommError): code = "BAD_INPUT"
class ConnectError(UniCommError): code = "CONNECT"
class HTTPError(UniCommError): code = "HTTP"
class LibraryError(UniCommError): code = "LIBRARY"

_BY_CODE = {c.code: c for c in (PQRequiredError, TLSHandshakeError, CertUntrustedError, TimeoutError,
                                BadInputError, ConnectError, HTTPError, LibraryError)}


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str]
    body: str
    protocol: str
    key_exchange: str
    cipher: str
    profile: str
    post_quantum: bool = True

    def text(self) -> str:
        return self.body

    def json(self) -> Any:
        return _json.loads(self.body)


@dataclass(frozen=True)
class VersionInfo:
    abi: int
    version: str
    profiles: list[str]
    key_exchange: dict[str, str] = field(default_factory=dict)


def _lib_name() -> str:
    return {"win32": "unicomm_core.dll", "darwin": "libunicomm_core.dylib"}.get(sys.platform, "libunicomm_core.so")


def _candidates() -> list[Path]:
    env = os.environ.get("UNICOMM_LIB")
    if env:
        return [Path(env)]
    here = Path(__file__).resolve().parent
    out = [here / _lib_name()]
    for start in (Path.cwd(), here):
        for d in (start, *start.parents):
            out += [d / "target" / "release" / _lib_name(), d / "mvp" / "target" / "release" / _lib_name()]
    return out


_lib: Optional[ctypes.CDLL] = None


def _load() -> ctypes.CDLL:
    global _lib
    if _lib is not None:
        return _lib
    path = next((p for p in _candidates() if p.is_file()), None)
    if path is None:
        raise LibraryError(f"native library {_lib_name()} not found",
                           "build it with 'cargo build --release' in mvp/, or set UNICOMM_LIB to its full path")
    lib = ctypes.CDLL(str(path))
    lib.uni_abi_version.restype = ctypes.c_int32
    abi = lib.uni_abi_version()
    if abi < 2 or not hasattr(lib, "uni_request_json"):
        raise LibraryError(f"native core ABI {abi} is too old (need 2): {path}", "rebuild the core: cargo build --release in mvp/")
    lib.uni_string_free.argtypes = [ctypes.c_void_p]
    lib.uni_request_json.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.uni_request_json.restype = ctypes.c_int32
    lib.uni_version_json.argtypes = []
    lib.uni_version_json.restype = ctypes.c_void_p
    _lib = lib
    return lib


def _take(lib: ctypes.CDLL, p: Optional[int]) -> str:
    if not p:
        return ""
    try:
        return ctypes.string_at(p).decode("utf-8")
    finally:
        lib.uni_string_free(p)


class Client:
    """Holds defaults. Client() = default profile, OS trust store, PQ mandatory."""

    def __init__(self, *, ca_path: Optional[str | os.PathLike[str]] = None, profile: Profile = "default",
                 http3: bool = False, timeout: Optional[float] = None, headers: Optional[Mapping[str, str]] = None):
        if profile not in ("default", "cnsa2"):
            raise BadInputError(f"unknown profile {profile!r}", "use 'default' (X25519MLKEM768) or 'cnsa2' (MLKEM1024)")
        self.ca_path = os.fspath(ca_path) if ca_path else None
        self.profile = profile
        self.http3 = http3
        self.timeout = timeout
        self.headers = dict(headers or {})

    def get(self, url: str, *, headers: Optional[Mapping[str, str]] = None) -> Response:
        return self.request("GET", url, headers=headers)

    def post(self, url: str, body: str | bytes = "", *, json: Any = None,
             headers: Optional[Mapping[str, str]] = None) -> Response:
        h = dict(headers or {})
        if json is not None:
            body = _json.dumps(json)
            h.setdefault("content-type", "application/json")
        return self.request("POST", url, body=body, headers=h)

    def request(self, method: str, url: str, *, body: str | bytes = "",
                headers: Optional[Mapping[str, str]] = None) -> Response:
        if not url.lower().startswith("https://"):
            raise BadInputError(f"url must start with https:// (got {url})",
                                "UniComm only speaks TLS 1.3 with post-quantum key exchange; use an https:// URL")
        lib = _load()
        opts: dict[str, Any] = {"url": url, "method": method.upper(), "headers": {**self.headers, **(headers or {})},
                                "http3": self.http3, "ca_path": self.ca_path, "profile": self.profile}
        if body:
            opts["body"] = body.decode("utf-8") if isinstance(body, bytes) else body
        if self.timeout:
            opts["timeout_ms"] = int(self.timeout * 1000)
        out = ctypes.c_void_p()
        lib.uni_request_json(_json.dumps(opts).encode(), ctypes.byref(out))
        r = _json.loads(_take(lib, out.value) or '{"ok":false,"error_code":"HTTP","error":"empty reply"}')
        if not r.get("ok"):
            code = r.get("error_code") or "HTTP"
            raise _BY_CODE.get(code, UniCommError)(r.get("error", "request failed"), r.get("hint", ""), code)
        return Response(status=r["status"], headers=r.get("headers") or {}, body=r.get("body", ""),
                        protocol=r.get("protocol", ""), key_exchange=r.get("key_exchange", ""),
                        cipher=r.get("cipher", ""), profile=r.get("profile", self.profile),
                        post_quantum=bool(r.get("post_quantum", True)))


_default = Client()


def get(url: str, **kw: Any) -> Response:
    return (Client(**kw) if kw else _default).get(url)


def post(url: str, body: str | bytes = "", *, json: Any = None, **kw: Any) -> Response:
    return (Client(**kw) if kw else _default).post(url, body, json=json)


def request(method: str, url: str, *, body: str | bytes = "", **kw: Any) -> Response:
    return (Client(**kw) if kw else _default).request(method, url, body=body)


def version() -> VersionInfo:
    lib = _load()
    v = _json.loads(_take(lib, lib.uni_version_json()))
    return VersionInfo(abi=v["abi"], version=v["version"], profiles=v.get("profiles", []), key_exchange=v.get("key_exchange", {}))
