/* UniComm C ABI v2. Link: libunicomm_core.{so,dylib} / unicomm_core.dll
   TLS policy is configurable per request (wire names):
     "hybrid"      DEFAULT. TLS 1.3 preferred (1.2 allowed over TCP); offers X25519MLKEM768, then X25519, secp256r1,
                   secp384r1. Classical fallback allowed; every result reports key_exchange and post_quantum.
     "pq-required" TLS 1.3, X25519MLKEM768 only; classical peers fail closed with PQ_REQUIRED.
     "cnsa2"       TLS 1.3, MLKEM1024, TLS13_AES_256_GCM_SHA384 only, ML-DSA-87 / P-384 certificates (TCP only).
     "classical"   X25519 / secp256r1 / secp384r1 only; explicit opt-in for legacy interop and benchmarking.
   Every char* returned by the library is freed with uni_string_free. */
#ifndef UNICOMM_H
#define UNICOMM_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Version of this ABI (2). Bindings must check >= 2 to use uni_request_json / uni_version_json. */
int32_t uni_abi_version(void);
/* Free a string returned by the library. */
void uni_string_free(char *p);
/* JSON: {"abi":2,"version":"0.3.0","policies":["hybrid","pq-required","cnsa2","classical"],"default_policy":"hybrid",
          "profiles":[same as policies],"key_exchange":{"hybrid":"X25519MLKEM768,X25519,secp256r1,secp384r1",
          "pq-required":"X25519MLKEM768","cnsa2":"MLKEM1024","classical":"X25519,secp256r1,secp384r1"}}. Free with uni_string_free. */
char *uni_version_json(void);
/* Start the server in the background: :8443 hybrid and :8446 pq-required (https/wss/h3 each); demo_insecure != 0
   adds :8444 classical and :8088 plaintext. 0 started, 1 already, -1 error. */
int32_t uni_server_start(const char *cert_dir, int32_t demo_insecure);
/* v2. One request. opts_json:
     {"url":"https://...", (required, https only)
      "method":"GET", "headers":{"k":"v"}, "body":"...", "http3":false,
      "ca_path":null, "policy":"hybrid"|"pq-required"|"cnsa2"|"classical" (default "hybrid"),
      "require_pq":false (true = sugar for pq-required), "profile":"default"|"cnsa2" (back-compat alias), "timeout_ms":10000}
   *out_json on success:
     {"ok":true,"status":200,"protocol":"HTTP/1.1"|"HTTP/3","key_exchange":"X25519MLKEM768","cipher":"TLS13_AES_256_GCM_SHA384",
      "post_quantum":true|false,"policy":"hybrid","profile":"hybrid","headers":{...},"body":"..."}
   PQ_REQUIRED is returned only when the policy demands PQ (pq-required, cnsa2).
   *out_json on failure:
     {"ok":false,"error_code":"PQ_REQUIRED"|"TLS_HANDSHAKE"|"CERT_UNTRUSTED"|"TIMEOUT"|"BAD_INPUT"|"CONNECT"|"HTTP",
      "error":"...","hint":"..."}
   Returns 0 on success, 1 on a request error, 2 on an internal error. Always free *out_json with uni_string_free. */
int32_t uni_request_json(const char *opts_json, char **out_json);
/* Additive (ABI still 2). Post-quantum primitives, JSON in, JSON out; binary values are standard base64. op_json: {"op":...}
   ops: "algorithms"; "keygen" {alg}; "encapsulate" {alg,public_key}; "decapsulate" {alg,private_key,ciphertext};
   "sign" {alg,private_key,message}; "verify" {alg,public_key,message,signature} -> {valid};
   "aead_seal" {key,plaintext,aad?}; "aead_open" {key,sealed,aad?}; "box_seal" {alg?,public_key,plaintext,aad?}; "box_open" {private_key,sealed,aad?}.
   alg: ml-kem-768, ml-kem-1024, ml-kem-1024+x25519 (sealed box only), ml-dsa-65, ml-dsa-87, aes-256-gcm (keygen only).
   *out_json: {"ok":true,...} or {"ok":false,"error_code":"BAD_INPUT"|"BAD_KEY"|"AUTH_FAILED"|"CRYPTO","error","hint"}.
   Free with uni_string_free. Returns 0 ok, 1 error reply, 2 internal error. Prototype, not audited: see docs/pqc.md. */
int32_t uni_pqc_json(const char *op_json, char **out_json);
/* v1 (kept). One GET. mode: 0 = pq-required, 1 = hybrid, 2 = classical; any other value is BAD_INPUT. http3 != 0 for HTTP/3. ca_path: extra trusted CA PEM or NULL.
   *out = JSON as uni_request_json; free with uni_string_free. Returns 0 on success. */
int32_t uni_request(const char *url, int32_t mode, int32_t http3, const char *ca_path, char **out);
#ifdef __cplusplus
}
#endif
#endif
