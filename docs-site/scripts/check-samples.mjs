// Checks that the identifiers used in the doc code samples exist in the real source. Zero dependencies.
// Not a compiler: it proves the names are real, so a rename in the code fails here. Run: node scripts/check-samples.mjs
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const src = (p) => readFileSync(join(root, p), 'utf8');
const checks = [
	['mvp/src/ffi.rs', ['pub fn request_value', 'uni_request_json', 'uni_version_json', 'uni_server_start', 'uni_abi_version', 'uni_string_free', 'pub const ABI_VERSION: i32 = 2', 'timeout_ms', 'require_pq', 'ca_path']],
	['mvp/include/unicomm.h', ['uni_request_json', 'uni_string_free', 'int32_t uni_request(']],
	['mvp/relay/goclient/policy.go', ['func TLSConfig', 'func KeyExchange', 'Hybrid ', 'PQRequired ', 'Classical ', 'ErrPQRequired']],
	['mvp/bindings/go/unicomm/unicomm.go', ['type Client struct', 'CAPath', 'HTTP3', 'PolicyPQRequired', 'PolicyCNSA2', 'func (c *Client) Get', 'func (c *Client) Do', 'KeyExchange', 'PostQuantum', 'Hint', 'Code']],
	['mvp/bindings/ts/unicomm.ts', ['export class Client', 'export class UniCommError', 'caPath', 'policy?: Policy', 'http3?: boolean', 'keyExchange']],
	['mvp/bindings/python/unicomm/__init__.py', ['class Client', 'ca_path', 'class PQRequiredError', 'class UniCommError', 'PQ_REQUIRED', 'CNSA2', 'http3: bool', 'key_exchange', 'post_quantum']],
	['mvp/bindings/csharp/UniComm/UniComm.cs', ['class UniCommClient', 'CaPath', 'Http3', 'Policy.Hybrid', 'PqRequired', 'GetAsync', 'class UniCommException', 'ErrorCodes', 'KeyExchange']],
	['mvp/bindings/java/UniComm.java', ['Builder caPath', 'Builder policy', 'Builder http3', 'HYBRID', 'PQ_REQUIRED', 'CNSA2', 'Response get(String url, Policy policy)', 'class UniCommException', 'String hint()', 'keyExchange']],
	['mvp/src/bin/pqcurl.rs', ['"--http3"', '"--require-pq"', '"--policy"', '"--classical"', '"--cacert"']],
	['mvp/src/bin/unicomm.rs', ['Cbom', 'Sign', 'Doctor']],
	['mvp/src/server.rs', ['"/sse"', '"/stream"', '"/download"', '"/upload"', '"/media/{name}"', '"/room/{name}"', '"/ws"', '"--public"', '"--profile"', '"--policy"', '"--demo-insecure"']],
	['mvp/src/bin/relay.rs', ['forward_listen', 'keys_file', 'auth_url', 'drain_secs']],
];
let bad = 0, n = 0;
for (const [file, needles] of checks) {
	let text;
	try { text = src(file); } catch { console.error('MISSING FILE', file); bad++; continue; }
	for (const s of needles) { n++; if (!text.includes(s)) { console.error(`NOT FOUND in ${file}: ${s}`); bad++; } }
}
console.log(`sample check: ${n} identifiers, ${bad} problems`);
process.exit(bad ? 1 : 0);
