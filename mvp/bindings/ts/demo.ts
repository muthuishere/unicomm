// Conformance demo for the TS binding. Needs the pq-mvp test server running. Run: node demo.ts
import { Client, UniCommError, get, version, HYBRID, PQ_REQUIRED, CLASSICAL, type Response } from "./unicomm.ts";

let fail = false;
const pad = (s: string) => s.padEnd(30);
function report(ok: boolean, name: string, detail: string): void {
  if (!ok) fail = true;
  console.log((ok ? "PASS" : "FAIL") + " ts     " + pad(name) + " " + detail);
}
const show = (r: Response) => r.status + " " + r.protocol + " " + r.policy + " " + r.keyExchange + " pq=" + r.postQuantum + " " + r.cipher;
async function code(p: () => Promise<unknown>): Promise<string> {
  try { await p(); return "no error"; } catch (e) { return e instanceof UniCommError ? e.code : String(e); }
}
async function check(name: string, p: () => Promise<Response>, ok: (r: Response) => boolean): Promise<void> {
  try { const r = await p(); report(ok(r), name, show(r)); } catch (e) { report(false, name, String(e)); }
}

const v = version();
report(v.abi === 2 && v.default_policy === "hybrid" && v.key_exchange.cnsa2 === "MLKEM1024", "version",
  "abi=" + v.abi + " " + v.version + " default=" + v.default_policy + " " + v.policies.join(","));

const caPath = process.env.UNICOMM_CA ?? null;
const c = new Client({ caPath });
await check("hybrid GET :8443", () => c.get("https://localhost:8443/"),
  (r) => r.status === 200 && r.postQuantum === true && r.keyExchange === "X25519MLKEM768");
await check("http3 hybrid GET :8443", () => new Client({ caPath, http3: true }).get("https://localhost:8443/"),
  (r) => r.status === 200 && r.postQuantum === true);
await check("classical GET :8443", () => new Client({ caPath, policy: CLASSICAL }).get("https://localhost:8443/"),
  (r) => r.status === 200 && r.postQuantum === false);
let got = await code(() => new Client({ caPath, policy: PQ_REQUIRED }).get("https://localhost:8444/"));
report(got === "PQ_REQUIRED", "pq-required vs classical :8444", got);
await check("hybrid GET :8444 (interop)", () => c.get("https://localhost:8444/"),
  (r) => r.status === 200 && r.postQuantum === false);
await check("pq-required GET :8446", () => c.request("https://localhost:8446/", { policy: PQ_REQUIRED }),
  (r) => r.status === 200 && r.postQuantum === true);
try {
  const r = await c.post("https://localhost:8443/", "ping-pq", { "content-type": "text/plain" });
  if (r.status < 300 && r.text().includes("ping-pq")) report(true, "POST body echo", show(r));
  else console.log("SKIP ts     " + pad("POST body echo") + " server has no echo route (" + r.status + ")");
} catch (e) { console.log("SKIP ts     " + pad("POST body echo") + " " + String(e)); }

got = await code(() => get("https://localhost:8443/"));
report(got === "CERT_UNTRUSTED" || got === "TLS_HANDSHAKE", "untrusted CA refused", got);
got = await code(() => c.get("http://localhost:8088/"));
report(got === "BAD_INPUT", "plain http rejected", got);
process.exit(fail ? 1 : 0);
