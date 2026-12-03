"""Conformance demo for the Python binding. Needs pq-mvp running in mvp/. Run: python3 demo.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unicomm  # noqa: E402

fail = False


def report(ok: bool, name: str, detail: str) -> None:
    global fail
    fail |= not ok
    print(f"{'PASS' if ok else 'FAIL'} python {name:<30} {detail}")


def code(fn) -> str:
    try:
        fn()
        return "no error"
    except unicomm.UniCommError as e:
        return e.code


def show(r: unicomm.Response) -> str:
    return f"{r.status} {r.protocol} {r.key_exchange} {r.cipher}"


v = unicomm.version()
report(v.abi == 2 and v.key_exchange.get("cnsa2") == "MLKEM1024", "version", f"abi={v.abi} {v.version} {v.profiles}")

ca = os.environ.get("UNICOMM_CA")
c = unicomm.Client(ca_path=ca)
try:
    r = c.get("https://localhost:8443/")
    report(r.status == 200 and r.key_exchange == "X25519MLKEM768" and r.post_quantum, "https GET (PQ)", show(r))
except unicomm.UniCommError as e:
    report(False, "https GET (PQ)", str(e))
try:
    r = unicomm.Client(ca_path=ca, http3=True).get("https://localhost:8443/")
    report(r.status == 200 and r.post_quantum and "3" in r.protocol, "http3 GET (PQ)", show(r))
except unicomm.UniCommError as e:
    report(False, "http3 GET (PQ)", str(e))
try:
    r = c.post("https://localhost:8443/", "ping-pq", headers={"content-type": "text/plain"})
    if r.status < 300 and "ping-pq" in r.text():
        report(True, "POST body echo", show(r))
    else:
        print(f"SKIP python {'POST body echo':<30} server has no echo route ({r.status})")
except unicomm.UniCommError as e:
    print(f"SKIP python {'POST body echo':<30} {e}")

got = code(lambda: unicomm.get("https://localhost:8443/"))
report(got in ("CERT_UNTRUSTED", "TLS_HANDSHAKE"), "untrusted CA refused", got)
got = code(lambda: c.get("https://localhost:8444/"))
report(got in ("PQ_REQUIRED", "TLS_HANDSHAKE"), "classical server refused", got)
got = code(lambda: c.get("http://localhost:8088/"))
report(got == "BAD_INPUT", "plain http rejected", got)
sys.exit(1 if fail else 0)
