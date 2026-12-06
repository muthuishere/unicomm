// Post-quantum primitives for Java: ML-KEM, ML-DSA, AES-256-GCM and a hybrid sealed box, over uni_pqc_json (FFM API, JDK 22+).
// All cryptography runs inside the UniComm Rust core (aws-lc-rs). PROTOTYPE: not audited.
// Binary values are byte[] (base64 on the wire). Failures throw Pqc.PqcException with a stable code().
// Run with: java --enable-native-access=ALL-UNNAMED ...
import java.util.*;

public final class Pqc {
    private Pqc() {}

    public static final String MLKEM768 = "ml-kem-768", MLKEM1024 = "ml-kem-1024", MLKEM1024_X25519 = "ml-kem-1024+x25519",
            MLDSA65 = "ml-dsa-65", MLDSA87 = "ml-dsa-87";

    /** Stable codes: BAD_INPUT, BAD_KEY, AUTH_FAILED, CRYPTO (LIBRARY when the native core is missing or too old). */
    public static final class PqcException extends RuntimeException {
        private final String code, hint;
        public PqcException(String code, String message, String hint) {
            super(hint == null || hint.isEmpty() ? code + ": " + message : code + ": " + message + " (hint: " + hint + ")");
            this.code = code; this.hint = hint == null ? "" : hint;
        }
        public String code() { return code; }
        public String hint() { return hint; }
    }

    /** ML-DSA private keys are PKCS#8 DER (seed form); ML-KEM private keys are the FIPS 203 decapsulation key. */
    public record KeyPair(String alg, byte[] publicKey, byte[] privateKey) {}
    public record Encapsulation(byte[] ciphertext, byte[] sharedSecret) {}

    @SuppressWarnings("unchecked")
    private static Map<String, Object> call(Map<String, Object> op) {
        String s;
        try { s = UniComm.pqcCall(UniComm.Json.write(op)); }
        catch (UniComm.UniCommException e) { throw new PqcException(e.code(), e.getMessage(), e.hint()); }
        Map<String, Object> r = (Map<String, Object>) UniComm.Json.parse(s.isEmpty() ? "{\"ok\":false,\"error_code\":\"CRYPTO\",\"error\":\"empty reply\"}" : s);
        if (!Boolean.TRUE.equals(r.get("ok")))
            throw new PqcException(String.valueOf(r.getOrDefault("error_code", "CRYPTO")), String.valueOf(r.getOrDefault("error", "failed")), String.valueOf(r.getOrDefault("hint", "")));
        return r;
    }

    private static String b(byte[] x) { return Base64.getEncoder().encodeToString(x == null ? new byte[0] : x); }
    private static byte[] d(Map<String, Object> r, String k) { return Base64.getDecoder().decode((String) r.get(k)); }
    private static Map<String, Object> op(String name, Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("op", name);
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    /** Every algorithm with sizes, standard and CNSA 2.0 status (list of maps). */
    @SuppressWarnings("unchecked")
    public static List<Object> algorithms() { return (List<Object>) call(op("algorithms")).get("algorithms"); }

    /** alg: ml-kem-768, ml-kem-1024, ml-kem-1024+x25519, ml-dsa-65 or ml-dsa-87. */
    public static KeyPair keyGen(String alg) {
        Map<String, Object> r = call(op("keygen", "alg", alg));
        return new KeyPair((String) r.get("alg"), d(r, "public_key"), d(r, "private_key"));
    }

    /** 32 random bytes for aesSeal / aesOpen. */
    public static byte[] newAesKey() { return d(call(op("keygen", "alg", "aes-256-gcm")), "key"); }

    public static Encapsulation kemEncapsulate(String alg, byte[] publicKey) {
        Map<String, Object> r = call(op("encapsulate", "alg", alg, "public_key", b(publicKey)));
        return new Encapsulation(d(r, "ciphertext"), d(r, "shared_secret"));
    }

    /** ML-KEM uses implicit rejection: a modified ciphertext gives a different secret, not an error. */
    public static byte[] kemDecapsulate(String alg, byte[] privateKey, byte[] ciphertext) {
        return d(call(op("decapsulate", "alg", alg, "private_key", b(privateKey), "ciphertext", b(ciphertext))), "shared_secret");
    }

    /** ML-DSA, FIPS 204 pure mode, empty context. */
    public static byte[] sign(String alg, byte[] privateKey, byte[] message) {
        return d(call(op("sign", "alg", alg, "private_key", b(privateKey), "message", b(message))), "signature");
    }

    /** true or false for a well-formed key; PqcException(BAD_KEY) for a malformed public key. */
    public static boolean verify(String alg, byte[] publicKey, byte[] message, byte[] signature) {
        return Boolean.TRUE.equals(call(op("verify", "alg", alg, "public_key", b(publicKey), "message", b(message), "signature", b(signature))).get("valid"));
    }

    /** AES-256-GCM with a random nonce. Returns nonce || ciphertext || tag. aad is authenticated, not encrypted (may be null). */
    public static byte[] aesSeal(byte[] key, byte[] plaintext, byte[] aad) {
        return d(call(op("aead_seal", "key", b(key), "plaintext", b(plaintext), "aad", b(aad))), "sealed");
    }

    public static byte[] aesOpen(byte[] key, byte[] sealedData, byte[] aad) {
        return d(call(op("aead_open", "key", b(key), "sealed", b(sealedData), "aad", b(aad))), "plaintext");
    }

    /** Seal to a recipient PUBLIC key (ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM). alg must match the key; null = ml-kem-1024+x25519. */
    public static byte[] boxEncrypt(String alg, byte[] publicKey, byte[] plaintext, byte[] aad) {
        Map<String, Object> o = op("box_seal", "public_key", b(publicKey), "plaintext", b(plaintext), "aad", b(aad));
        if (alg != null) o.put("alg", alg);
        return d(call(o), "sealed");
    }

    public static byte[] boxDecrypt(byte[] privateKey, byte[] sealedData, byte[] aad) {
        return d(call(op("box_open", "private_key", b(privateKey), "sealed", b(sealedData), "aad", b(aad))), "plaintext");
    }
}
