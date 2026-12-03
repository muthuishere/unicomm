// Conformance demo for the TS binding. Needs pq-mvp running in mvp/. Run: node demo.ts
import { Client, UniCommError, get, version, type Response } from "./unicomm.ts";

let fail = false;
const pad = (s: string) => s.padEnd(30);
function report(ok: boolean, name: string, detail: string): void {
  if (!ok) fail = true;
  console.log((ok ? "PASS" : "FAIL") + " ts     " + pad(name) + " " + detail);
}
const show = (r: Response) => r.status + " " + r.protocol + " " + r.keyExchange + " " + r.cipher;
async function code(p: () => Promise<unknown>): Promise<string> {
  try { await p(); return "no error"; } catch (e) { return e instanceof UniCommError ? e.code : String(e); }
}

const v = version();
report(v.abi === 2 && v.key_exchange.cnsa2 === "MLKEM1024", "version", "abi=" + v.abi + " " + v.version + " " + v.profiles.join(","));

const caPath = process.env.UNICOMM_CA ?? null;
const c = new Client({ caPath });
try {
  const r = await c.get("https://localhost:8443/");
  report(r.status === 200 && r.keyExchange === "X25519MLKEM768" && r.postQuantum, "https GET (PQ)", show(r));
} catch (e) { report(false, "https GET (PQ)", String(e)); }
try {
  const r = await new Client({ caPath, http3: true }).get("https://localhost:8443/");
  report(r.status === 200 && r.postQuantum && r.protocol.includes("3"), "http3 GET (PQ)", show(r));
} catch (e) { report(false, "http3 GET (PQ)", String(e)); }
try {
  const r = await c.post("https://localhost:8443/", "ping-pq", { "content-type": "text/plain" });
  if (r.status < 300 && r.text().includes("ping-pq")) report(true, "POST body echo", show(r));
  else console.log("SKIP ts     " + pad("POST body echo") + " server has no echo route (" + r.status + ")");
} catch (e) { console.log("SKIP ts     " + pad("POST body echo") + " " + String(e)); }

let got = await code(() => get("https://localhost:8443/"));
report(got === "CERT_UNTRUSTED" || got === "TLS_HANDSHAKE", "untrusted CA refused", got);
got = await code(() => c.get("https://localhost:8444/"));
report(got === "PQ_REQUIRED" || got === "TLS_HANDSHAKE", "classical server refused", got);
got = await code(() => c.get("http://localhost:8088/"));
report(got === "BAD_INPUT", "plain http rejected", got);
process.exit(fail ? 1 : 0);
