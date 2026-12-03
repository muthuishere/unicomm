"""Conformance demo for the Python binding. Needs the pq-mvp test server running. Run: python3 demo.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unicomm  # noqa: E402
from unicomm import CLASSICAL, PQ_REQUIRED  # noqa: E402

fail = False


def report(ok: bool, name: str, detail: str) -> None:
    global fail
    fail |= not ok
    print(f"{'PASS' if ok else 'FAIL'} python {name:<34} {detail}")


def show(r: unicomm.Response) -> str:
    return f"{r.status} {r.protocol} {r.key_exchange} {r.cipher} policy={r.policy} pq={r.post_quantum}"


def expect_ok(name: str, fn, check) -> None:
    try:
        r = fn()
        report(r.status == 200 and check(r), name, show(r))
    except unicomm.UniCommError as e:
        report(False, name, str(e))


def expect_err(name: str, fn, codes) -> None:
    try:
        fn()
        report(False, name, "no error")
    except unicomm.UniCommError as e:
        report(e.code in codes, name, e.code)


ca = os.environ.get("UNICOMM_CA")
c = unicomm.Client(ca_path=ca)

v = unicomm.version()
report(v.abi == 2 and v.default_policy == "hybrid" and v.key_exchange.get("cnsa2") == "MLKEM1024", "version",
       f"abi={v.abi} {v.version} default={v.default_policy} policies={v.policies}")

expect_ok("hybrid GET :8443", lambda: c.get("https://localhost:8443/"),
          lambda r: r.post_quantum and r.key_exchange == "X25519MLKEM768")
expect_ok("http3 hybrid GET :8443", lambda: unicomm.Client(ca_path=ca, http3=True).get("https://localhost:8443/"),
          lambda r: r.post_quantum and "3" in r.protocol)
expect_ok("classical GET :8443", lambda: c.get("https://localhost:8443/", policy=CLASSICAL),
          lambda r: not r.post_quantum)
expect_err("pq-required vs classical :8444", lambda: c.get("https://localhost:8444/", policy=PQ_REQUIRED), ("PQ_REQUIRED",))
expect_ok("hybrid interop :8444", lambda: c.get("https://localhost:8444/"), lambda r: not r.post_quantum)
expect_ok("pq-required GET :8446", lambda: unicomm.Client(ca_path=ca, policy=PQ_REQUIRED).get("https://localhost:8446/"),
          lambda r: r.post_quantum)
expect_err("untrusted CA refused", lambda: unicomm.get("https://localhost:8443/"), ("CERT_UNTRUSTED", "TLS_HANDSHAKE"))
expect_err("plain http rejected", lambda: c.get("http://localhost:8088/"), ("BAD_INPUT",))

try:
    r = c.post("https://localhost:8443/", "ping-pq", headers={"content-type": "text/plain"})
    if r.status < 300 and "ping-pq" in r.text():
        report(True, "POST body echo", show(r))
    else:
        print(f"SKIP python {'POST body echo':<34} server has no echo route ({r.status})")
except unicomm.UniCommError as e:
    print(f"SKIP python {'POST body echo':<34} {e}")
sys.exit(1 if fail else 0)
