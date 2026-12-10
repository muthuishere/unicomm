// UniComm: HTTPS / HTTP/3 client for Node.js with a configurable TLS 1.3 policy (hybrid post-quantum by default); koffi over the C ABI v2).
// Written for Node 24 type stripping: no enums, namespaces or parameter properties.
import koffi from "koffi";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

/** TLS key-exchange policy. HYBRID (default) prefers X25519MLKEM768 and falls back to classical groups. */
export type Policy = "hybrid" | "pq-required" | "cnsa2" | "classical";
/** Back-compat: "default" is an alias of "hybrid". */
export type Profile = Policy | "default";
export const HYBRID = "hybrid" as const;
export const PQ_REQUIRED = "pq-required" as const;
export const CNSA2 = "cnsa2" as const;
export const CLASSICAL = "classical" as const;
const POLICIES: readonly string[] = [HYBRID, PQ_REQUIRED, CNSA2, CLASSICAL];

function resolvePolicy(p: string | undefined | null): Policy {
  const v = p ?? HYBRID;
  if (v === "default") return HYBRID;
  if (!POLICIES.includes(v)) throw new UniCommError("BAD_INPUT", "unknown policy " + v,
    "use 'hybrid', 'pq-required', 'cnsa2' or 'classical'");
  return v as Policy;
}
export type ErrorCode =
  | "PQ_REQUIRED" | "TLS_HANDSHAKE" | "CERT_UNTRUSTED" | "TIMEOUT"
  | "BAD_INPUT" | "CONNECT" | "HTTP" | "LIBRARY";

/** Every failure. code is stable, hint says how to fix it. */
export class UniCommError extends Error {
  readonly code: ErrorCode;
  readonly hint: string;
  constructor(code: ErrorCode, message: string, hint = "") {
    super(hint ? code + ": " + message + " (hint: " + hint + ")" : code + ": " + message);
    this.name = "UniCommError";
    this.code = code;
    this.hint = hint;
  }
}

export interface ClientOptions {
  /** Extra PEM CA trusted in addition to the OS store. */
  caPath?: string | null;
  /** TLS policy, default "hybrid". */
  policy?: Policy;
  /** Back-compat alias for policy ("default" = hybrid). */
  profile?: Profile;
  http3?: boolean;
  timeoutMs?: number;
  headers?: Record<string, string>;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
  /** Per-request policy override. */
  policy?: Policy;
}

export class Response {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: string;
  readonly protocol: string;
  readonly keyExchange: string;
  readonly cipher: string;
  readonly policy: Policy;
  readonly profile: Policy;
  /** true when a post-quantum key exchange was negotiated. */
  readonly postQuantum: boolean;
  constructor(r: any) {
    this.status = r.status;
    this.headers = r.headers ?? {};
    this.body = r.body ?? "";
    this.protocol = r.protocol ?? "";
    this.keyExchange = r.key_exchange ?? "";
    this.cipher = r.cipher ?? "";
    this.policy = resolvePolicy(r.policy ?? r.profile);
    this.profile = this.policy;
    this.postQuantum = r.post_quantum === true;
  }
  text(): string { return this.body; }
  json<T = unknown>(): T { return JSON.parse(this.body) as T; }
}

export interface VersionInfo {
  abi: number;
  version: string;
  policies: Policy[];
  default_policy: Policy;
  profiles: Policy[];
  key_exchange: Record<string, string>;
}

const libName = process.platform === "win32" ? "unicomm_core.dll"
  : process.platform === "darwin" ? "libunicomm_core.dylib" : "libunicomm_core.so";

function candidates(): string[] {
  if (process.env.UNICOMM_LIB) return [process.env.UNICOMM_LIB];
  const here = path.dirname(fileURLToPath(import.meta.url));
  const out = [path.join(here, libName)];
  // npm: the library ships in the per-platform package (@muthuishere/unicomm-<platform>-<arch>), an optionalDependency
  try { out.push(createRequire(import.meta.url).resolve("@muthuishere/unicomm-" + process.platform + "-" + process.arch + "/" + libName)); } catch { /* not installed */ }
  for (const start of [process.cwd(), here]) {
    for (let d = start; ; d = path.dirname(d)) {
      out.push(path.join(d, "target", "release", libName), path.join(d, "mvp", "target", "release", libName));
      if (path.dirname(d) === d) break;
    }
  }
  return out;
}

interface Native { free: any; req: any; ver: any; pqc: any }
let native: Native | null = null;

function load(): Native {
  if (native) return native;
  const p = candidates().find((c) => fs.existsSync(c));
  if (!p) throw new UniCommError("LIBRARY", "native library " + libName + " not found",
    "build it with 'cargo build --release' in mvp/, or set UNICOMM_LIB to its full path");
  const lib = koffi.load(p);
  const abi = lib.func("int32_t uni_abi_version()")();
  if (abi < 2) throw new UniCommError("LIBRARY", "native core ABI " + abi + " is too old (need 2): " + p,
    "rebuild the core: cargo build --release in mvp/");
  native = {
    free: lib.func("void uni_string_free(void *p)"),
    req: lib.func("int32_t uni_request_json(const char *opts, _Out_ void **out)"),
    ver: lib.func("void *uni_version_json()"),
    pqc: (() => { try { return lib.func("int32_t uni_pqc_json(const char *op, _Out_ void **out)"); } catch { return null; } })(),
  };
  return native;
}

function take(n: Native, p: unknown): string {
  if (!p) return "";
  try { return koffi.decode(p, "char", -1); } finally { n.free(p); }
}

function buildOpts(c: Client, url: string, o: RequestOptions): string {
  if (!/^https:\/\//i.test(url)) throw new UniCommError("BAD_INPUT", "url must start with https:// (got " + url + ")",
    "UniComm only speaks TLS 1.3; use an https:// URL");
  const opts: Record<string, unknown> = {
    url, method: (o.method ?? "GET").toUpperCase(), headers: { ...c.headers, ...(o.headers ?? {}) },
    http3: c.http3, ca_path: c.caPath ?? null, policy: resolvePolicy(o.policy ?? c.policy),
  };
  if (o.body) opts.body = o.body;
  if (c.timeoutMs) opts.timeout_ms = c.timeoutMs;
  return JSON.stringify(opts);
}

function parse(s: string): Response {
  const r = JSON.parse(s || '{"ok":false,"error_code":"HTTP","error":"empty reply"}');
  if (!r.ok) throw new UniCommError((r.error_code ?? "HTTP") as ErrorCode, r.error ?? "request failed", r.hint ?? "");
  return new Response(r);
}

/** Holds defaults. new Client() = hybrid policy (PQ preferred, classical fallback), OS trust store. */
export class Client {
  readonly caPath: string | null;
  readonly policy: Policy;
  readonly http3: boolean;
  readonly timeoutMs: number | undefined;
  readonly headers: Record<string, string>;
  constructor(opts: ClientOptions = {}) {
    this.caPath = opts.caPath ?? null;
    this.policy = resolvePolicy(opts.policy ?? opts.profile);
    this.http3 = opts.http3 ?? false;
    this.timeoutMs = opts.timeoutMs;
    this.headers = { ...(opts.headers ?? {}) };
  }

  /** Runs on a koffi worker thread; the event loop stays free. */
  request(url: string, o: RequestOptions = {}): Promise<Response> {
    return new Promise((resolve, reject) => {
      try {
        const n = load();
        const out = [null];
        n.req.async(buildOpts(this, url, o), out, (err: unknown) => {
          if (err) return reject(err);
          try { resolve(parse(take(n, out[0]))); } catch (e) { reject(e); }
        });
      } catch (e) { reject(e); }
    });
  }

  /** Blocking variant for scripts. */
  requestSync(url: string, o: RequestOptions = {}): Response {
    const n = load();
    const out = [null];
    n.req(buildOpts(this, url, o), out);
    return parse(take(n, out[0]));
  }

  get(url: string, headers?: Record<string, string>): Promise<Response> { return this.request(url, { headers }); }

  post(url: string, body: string | object, headers: Record<string, string> = {}): Promise<Response> {
    if (typeof body !== "string") {
      return this.request(url, { method: "POST", body: JSON.stringify(body), headers: { "content-type": "application/json", ...headers } });
    }
    return this.request(url, { method: "POST", body, headers });
  }
}

const defaultClient = new Client();
export const get = (url: string, headers?: Record<string, string>): Promise<Response> => defaultClient.get(url, headers);
export const post = (url: string, body: string | object, headers?: Record<string, string>): Promise<Response> => defaultClient.post(url, body, headers);
export const request = (url: string, o?: RequestOptions): Promise<Response> => defaultClient.request(url, o);

/** One post-quantum operation (see pqc.ts): JSON in, parsed JSON out. Used by pqc.ts. */
export function pqcCall(op: Record<string, unknown>): Record<string, any> {
  const n = load();
  if (!n.pqc) throw new UniCommError("LIBRARY", "native core has no uni_pqc_json", "rebuild the core: cargo build --release in mvp/");
  const out = [null];
  n.pqc(JSON.stringify(op), out);
  return JSON.parse(take(n, out[0]) || '{"ok":false,"error_code":"CRYPTO","error":"empty reply"}');
}

export function version(): VersionInfo {
  const n = load();
  return JSON.parse(take(n, n.ver())) as VersionInfo;
}
