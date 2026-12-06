// Post-quantum primitives for .NET: ML-KEM, ML-DSA, AES-256-GCM and a hybrid sealed box, over uni_pqc_json.
// All cryptography runs inside the UniComm Rust core (aws-lc-rs). PROTOTYPE: not audited.
// Binary values are byte[] (base64 on the wire). Failures throw PqcException with a stable Code.
using System.Text.Json.Nodes;

namespace Deemwar.UniComm;

/// <summary>Stable codes: BAD_INPUT, BAD_KEY, AUTH_FAILED, CRYPTO (LIBRARY when the native core is missing or too old).</summary>
public sealed class PqcException(string code, string message, string hint = "")
    : Exception(string.IsNullOrEmpty(hint) ? $"{code}: {message}" : $"{code}: {message} (hint: {hint})")
{
    public string Code { get; } = code;
    public string Hint { get; } = hint;
}

/// <summary>A generated key pair. ML-DSA private keys are PKCS#8 DER (seed form); ML-KEM private keys are the FIPS 203 decapsulation key.</summary>
public sealed record PqcKeyPair(string Alg, byte[] PublicKey, byte[] PrivateKey);

public static class Pqc
{
    public const string MlKem768 = "ml-kem-768", MlKem1024 = "ml-kem-1024", MlKem1024X25519 = "ml-kem-1024+x25519",
        MlDsa65 = "ml-dsa-65", MlDsa87 = "ml-dsa-87";

    static JsonNode Call(JsonObject op)
    {
        Native.EnsureLoaded();
        string s;
        try
        {
            Native.uni_pqc_json(op.ToJsonString(), out var p);
            s = Native.Take(p);
        }
        catch (EntryPointNotFoundException)
        {
            throw new PqcException(ErrorCodes.Library, "native core has no uni_pqc_json", "rebuild the core: cargo build --release in mvp/");
        }
        var r = JsonNode.Parse(s.Length > 0 ? s : """{"ok":false,"error_code":"CRYPTO","error":"empty reply"}""")!;
        if (r["ok"]?.GetValue<bool>() != true)
            throw new PqcException((string?)r["error_code"] ?? "CRYPTO", (string?)r["error"] ?? "failed", (string?)r["hint"] ?? "");
        return r;
    }

    static byte[] D(JsonNode r, string k) => Convert.FromBase64String((string)r[k]!);
    static string B(byte[] b) => Convert.ToBase64String(b);

    /// <summary>Every algorithm with sizes, standard and CNSA 2.0 status (JSON array).</summary>
    public static JsonArray Algorithms() => Call(new JsonObject { ["op"] = "algorithms" })["algorithms"]!.AsArray();

    /// <summary>alg: ml-kem-768, ml-kem-1024, ml-kem-1024+x25519, ml-dsa-65 or ml-dsa-87.</summary>
    public static PqcKeyPair KeyGen(string alg)
    {
        var r = Call(new JsonObject { ["op"] = "keygen", ["alg"] = alg });
        return new PqcKeyPair((string)r["alg"]!, D(r, "public_key"), D(r, "private_key"));
    }

    /// <summary>32 random bytes for AesSeal / AesOpen.</summary>
    public static byte[] NewAesKey() => D(Call(new JsonObject { ["op"] = "keygen", ["alg"] = "aes-256-gcm" }), "key");

    public static (byte[] Ciphertext, byte[] SharedSecret) KemEncapsulate(string alg, byte[] publicKey)
    {
        var r = Call(new JsonObject { ["op"] = "encapsulate", ["alg"] = alg, ["public_key"] = B(publicKey) });
        return (D(r, "ciphertext"), D(r, "shared_secret"));
    }

    /// <summary>ML-KEM uses implicit rejection: a modified ciphertext gives a different secret, not an error.</summary>
    public static byte[] KemDecapsulate(string alg, byte[] privateKey, byte[] ciphertext) =>
        D(Call(new JsonObject { ["op"] = "decapsulate", ["alg"] = alg, ["private_key"] = B(privateKey), ["ciphertext"] = B(ciphertext) }), "shared_secret");

    /// <summary>ML-DSA, FIPS 204 pure mode, empty context.</summary>
    public static byte[] Sign(string alg, byte[] privateKey, byte[] message) =>
        D(Call(new JsonObject { ["op"] = "sign", ["alg"] = alg, ["private_key"] = B(privateKey), ["message"] = B(message) }), "signature");

    /// <summary>true or false for a well-formed key; PqcException(BAD_KEY) for a malformed public key.</summary>
    public static bool Verify(string alg, byte[] publicKey, byte[] message, byte[] signature) =>
        Call(new JsonObject { ["op"] = "verify", ["alg"] = alg, ["public_key"] = B(publicKey), ["message"] = B(message), ["signature"] = B(signature) })["valid"]!.GetValue<bool>();

    /// <summary>AES-256-GCM with a random nonce. Returns nonce || ciphertext || tag. aad is authenticated, not encrypted.</summary>
    public static byte[] AesSeal(byte[] key, byte[] plaintext, byte[]? aad = null) =>
        D(Call(new JsonObject { ["op"] = "aead_seal", ["key"] = B(key), ["plaintext"] = B(plaintext), ["aad"] = B(aad ?? []) }), "sealed");

    public static byte[] AesOpen(byte[] key, byte[] sealedData, byte[]? aad = null) =>
        D(Call(new JsonObject { ["op"] = "aead_open", ["key"] = B(key), ["sealed"] = B(sealedData), ["aad"] = B(aad ?? []) }), "plaintext");

    /// <summary>Seal to a recipient PUBLIC key (ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM). alg must match the key (default ml-kem-1024+x25519).</summary>
    public static byte[] BoxEncrypt(byte[] publicKey, byte[] plaintext, byte[]? aad = null, string? alg = null)
    {
        var op = new JsonObject { ["op"] = "box_seal", ["public_key"] = B(publicKey), ["plaintext"] = B(plaintext), ["aad"] = B(aad ?? []) };
        if (alg != null) op["alg"] = alg;
        return D(Call(op), "sealed");
    }

    public static byte[] BoxDecrypt(byte[] privateKey, byte[] sealedData, byte[]? aad = null) =>
        D(Call(new JsonObject { ["op"] = "box_open", ["private_key"] = B(privateKey), ["sealed"] = B(sealedData), ["aad"] = B(aad ?? []) }), "plaintext");
}
