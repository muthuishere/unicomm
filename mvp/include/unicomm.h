/* UniComm C ABI v2. Link: libunicomm_core.{so,dylib} / unicomm_core.dll
   Post-quantum is mandatory. Profiles: "default" (TLS 1.3, X25519MLKEM768, AES-256-GCM preferred)
   and "cnsa2" (TLS 1.3, MLKEM1024, TLS13_AES_256_GCM_SHA384 only, ML-DSA-87 / P-384 certificates).
   There is no classical mode. Every char* returned by the library is freed with uni_string_free. */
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
/* JSON: {"abi":2,"version":"0.2.0","profiles":["default","cnsa2"],
          "key_exchange":{"default":"X25519MLKEM768","cnsa2":"MLKEM1024"}}. Free with uni_string_free. */
char *uni_version_json(void);
/* Start the PQ server in the background (https/wss :8443, h3 udp/8443). 0 started, 1 already, -1 error. */
int32_t uni_server_start(const char *cert_dir, int32_t demo_insecure);
/* v2. One request. opts_json:
     {"url":"https://...", (required, https only)
      "method":"GET", "headers":{"k":"v"}, "body":"...", "http3":false,
      "ca_path":null, "profile":"default"|"cnsa2", "timeout_ms":10000}
   *out_json on success:
     {"ok":true,"status":200,"protocol":"HTTP/1.1"|"HTTP/3","key_exchange":"X25519MLKEM768","cipher":"TLS13_AES_256_GCM_SHA384",
      "post_quantum":true,"profile":"default","headers":{...},"body":"..."}
   *out_json on failure:
     {"ok":false,"error_code":"PQ_REQUIRED"|"TLS_HANDSHAKE"|"CERT_UNTRUSTED"|"TIMEOUT"|"BAD_INPUT"|"CONNECT"|"HTTP",
      "error":"...","hint":"..."}
   Returns 0 on success, 1 on a request error, 2 on an internal error. Always free *out_json with uni_string_free. */
int32_t uni_request_json(const char *opts_json, char **out_json);
/* v1 (kept). GET over TLS 1.3 with the default profile. mode must be 0 (post-quantum required); any other value
   is refused with BAD_INPUT. http3 != 0 for HTTP/3. ca_path: extra trusted CA PEM or NULL.
   *out = JSON as uni_request_json; free with uni_string_free. Returns 0 on success. */
int32_t uni_request(const char *url, int32_t mode, int32_t http3, const char *ca_path, char **out);
#ifdef __cplusplus
}
#endif
#endif
