// UniComm: post-quantum-only HTTPS / HTTP/3 client for Node.js (koffi over the C ABI v2).
// Written for Node 24 type stripping: no enums, namespaces or parameter properties.
import koffi from "koffi";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export type Profile = "default" | "cnsa2";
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
  profile?: Profile;
  http3?: boolean;
  timeoutMs?: number;
  headers?: Record<string, string>;
}

export interface RequestOptions {
  method?: string;
  headers?: Record<string, string>;
  body?: string;
}

export class Response {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: string;
  readonly protocol: string;
  readonly keyExchange: string;
  readonly cipher: string;
  readonly profile: Profile;
  readonly postQuantum: true = true;
  constructor(r: any) {
    this.status = r.status;
    this.headers = r.headers ?? {};
    this.body = r.body ?? "";
    this.protocol = r.protocol ?? "";
    this.keyExchange = r.key_exchange ?? "";
    this.cipher = r.cipher ?? "";
    this.profile = r.profile ?? "default";
  }
  text(): string { return this.body; }
  json<T = unknown>(): T { return JSON.parse(this.body) as T; }
}

export interface VersionInfo {
  abi: number;
  version: string;
  profiles: Profile[];
  key_exchange: Record<string, string>;
}

const libName = process.platform === "win32" ? "unicomm_core.dll"
  : process.platform === "darwin" ? "libunicomm_core.dylib" : "libunicomm_core.so";

function candidates(): string[] {
  if (process.env.UNICOMM_LIB) return [process.env.UNICOMM_LIB];
  const here = path.dirname(fileURLToPath(import.meta.url));
  const out = [path.join(here, libName)];
  for (const start of [process.cwd(), here]) {
    for (let d = start; ; d = path.dirname(d)) {
      out.push(path.join(d, "target", "release", libName), path.join(d, "mvp", "target", "release", libName));
      if (path.dirname(d) === d) break;
    }
  }
  return out;
}

interface Native { free: any; req: any; ver: any }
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
  };
  return native;
}

function take(n: Native, p: unknown): string {
  if (!p) return "";
  try { return koffi.decode(p, "char", -1); } finally { n.free(p); }
}

function buildOpts(c: Required<Omit<ClientOptions, "caPath" | "timeoutMs">> & ClientOptions, url: string, o: RequestOptions): string {
  if (!/^https:\/\//i.test(url)) throw new UniCommError("BAD_INPUT", "url must start with https:// (got " + url + ")",
    "UniComm only speaks TLS 1.3 with post-quantum key exchange; use an https:// URL");
  const opts: Record<string, unknown> = {
    url, method: (o.method ?? "GET").toUpperCase(), headers: { ...c.headers, ...(o.headers ?? {}) },
    http3: c.http3, ca_path: c.caPath ?? null, profile: c.profile,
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

/** Holds defaults. new Client() = default profile, OS trust store, PQ mandatory. */
export class Client {
  readonly caPath: string | null;
  readonly profile: Profile;
  readonly http3: boolean;
  readonly timeoutMs: number | undefined;
  readonly headers: Record<string, string>;
  constructor(opts: ClientOptions = {}) {
    const profile = opts.profile ?? "default";
    if (profile !== "default" && profile !== "cnsa2") throw new UniCommError("BAD_INPUT", "unknown profile " + profile,
      "use 'default' (X25519MLKEM768) or 'cnsa2' (MLKEM1024)");
    this.caPath = opts.caPath ?? null;
    this.profile = profile;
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

export function version(): VersionInfo {
  const n = load();
  return JSON.parse(take(n, n.ver())) as VersionInfo;
}
