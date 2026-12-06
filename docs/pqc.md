# Post-quantum primitives (beyond TLS)

UniComm's TLS policies (see `docs/` and ADR-0020) cover the wire. This page covers the other case: an application that needs a post-quantum
key encapsulation, signature or encrypted blob **directly** (files at rest, messages, release signing, tokens).

**Status: prototype, not audited, not FIPS-validated.** The code is a thin wrapper (`mvp/src/pqc.rs`) over aws-lc-rs 1.19 / AWS-LC (the non-FIPS build).
There is no custom cryptography: no hand-written lattice, hash, MAC or AEAD code; the only code of ours is argument checking, the
sealed-box framing and key-derivation inputs. Do not rely on it for production secrets before an independent review.

## Primitives and standards

| primitive | UniComm name | standard | CNSA 2.0 |
|---|---|---|---|
| ML-KEM-768 key encapsulation | `ml-kem-768` | NIST FIPS 203 (parameter set ML-KEM-768) | not the CNSA 2.0 level (it asks for ML-KEM-1024) |
| ML-KEM-1024 key encapsulation | `ml-kem-1024` | NIST FIPS 203 (ML-KEM-1024) | yes |
| ML-DSA-65 signatures | `ml-dsa-65` | NIST FIPS 204 (ML-DSA-65) | not the CNSA 2.0 level (it asks for ML-DSA-87) |
| ML-DSA-87 signatures | `ml-dsa-87` | NIST FIPS 204 (ML-DSA-87) | yes |
| AES-256-GCM | `aes-256-gcm` | NIST SP 800-38D | yes (AES-256) |
| HKDF-SHA384 | inside the sealed box | RFC 5869 over SHA-384 (FIPS 180-4) | SHA-384 is the CNSA 2.0 hash |
| X25519 (optional hybrid layer) | `ml-kem-1024+x25519` | RFC 7748 | no: classical, extra defence in depth only |
| sealed box | `ml-kem-1024` / `ml-kem-1024+x25519` | composition of the above | the `ml-kem-1024` form uses only CNSA 2.0 algorithms |

"CNSA 2.0" here means the algorithm choices named in the NSA CNSA 2.0 suite (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384). UniComm does not claim
CNSA 2.0 compliance or any certification; compliance is a property of a validated system, not of a library function.

Sizes in bytes (checked by a unit test against what aws-lc-rs produces): ML-KEM-768 public key 1184, private key 2400, ciphertext 1088;
ML-KEM-1024 public key 1568, private key 3168, ciphertext 1568; shared secret 32. ML-DSA-65 public key 1952, signature 3309;
ML-DSA-87 public key 2592, signature 4627.

## Behaviour you should know

* **ML-KEM implicit rejection (FIPS 203):** decapsulating a modified ciphertext does not fail; it returns a different pseudo-random secret. The mismatch shows when the secret is used (the sealed box then fails authentication).
* **ML-DSA** is the pure FIPS 204 mode with an **empty context**; aws-lc-rs exposes no context string or pre-hash mode. Signing is randomized (hedged). `verify` returns false for a bad signature and errors only for a malformed key.
* **ML-DSA private key format:** PKCS#8 v1 DER containing the 32-byte seed (the same form `unicomm sign` stores). ML-KEM private key: the raw FIPS 203 decapsulation key. Public keys are the raw FIPS encodings.
* **AES-256-GCM:** random 96-bit nonce per message (aws-lc-rs `RandomizedNonceKey`); output is nonce || ciphertext || tag. Do not encrypt more than about 2^32 messages under one key.
* **Zeroization:** keys and shared secrets held in Rust are wiped on drop (zeroize; aws-lc-rs wipes its own key objects). Across the C ABI, keys travel inside JSON strings that the caller frees with `uni_string_free` (freed, not wiped), and language runtimes copy them again, so treat a binding's key material as sensitive but not wipe-guaranteed.

## Sealed box v1 (ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM)

Encrypt to a recipient's **public** key only.

```
byte 0    version  0x01
byte 1    suite    0x01 = ML-KEM-1024    0x02 = ML-KEM-1024 + X25519
1568 B    ML-KEM-1024 ciphertext
32 B      ephemeral X25519 public key              (suite 0x02 only)
12 B      AES-256-GCM nonce
n + 16 B  AES-256-GCM ciphertext and tag

key = HKDF-SHA384(salt = "unicomm-sealedbox-v1",
                  ikm  = ss_mlkem [ || ss_x25519 ],
                  info = "unicomm-sealedbox-v1" || version || suite || kem_ct || eph_x25519_pub || recipient_x25519_pub)
AEAD associated data = version || suite || caller aad
```

Recipient key: ML-KEM-1024 key, then (suite 2) the 32-byte X25519 key. The suite is bound into the key and the AAD, so changing the header, the
KEM ciphertext, the ephemeral key, the nonce or the body makes decryption fail (tested). In the hybrid suite both the ML-KEM and the X25519 secret are
mixed in, so an attacker must break both. This composition is ours and is **not** a published standard (it follows the general HPKE / X-Wing style); it has had no
external review.

## Where it lives

| surface | how |
|---|---|
| Rust | `unicomm_core::pqc` (`kem_*`, `dsa_*`, `aes256gcm_*`, `box_*`, `call_json`) |
| C ABI | `uni_pqc_json(op_json, &out)` in `mvp/include/unicomm.h`; additive, ABI stays 2. JSON in, JSON out, base64 values; ops `algorithms keygen encapsulate decapsulate sign verify aead_seal aead_open box_seal box_open`; errors `BAD_INPUT BAD_KEY AUTH_FAILED CRYPTO` |
| Go, Python, TypeScript, C#, Java | typed wrappers, table in `mvp/bindings/README.md`, one smoke test each |
| CLI | `unicomm pqc keygen|encrypt|decrypt|sign|verify` (files are text: a header line `unicomm-pqc v1 <alg> <kind>` and one base64 line; key files are 0600; `-` is stdin/stdout) |
| Browser playground | `GET /playground` on `unicomm server` (see below) |

```sh
unicomm pqc keygen --alg ml-kem-1024+x25519 --out me          # me.pub, me.key
unicomm pqc encrypt --key me.pub --in note.txt --out note.sealed
unicomm pqc decrypt --key me.key --in note.sealed --out note.out
unicomm pqc keygen --alg ml-dsa-87 --out signer
unicomm pqc sign   --key signer.key --in release.tar              # writes release.tar.sig
unicomm pqc verify --key signer.pub --in release.tar              # exit 1 when invalid
```

## Tests: what is a known-answer test and what is not

* `mvp/tests/pqc_kat.rs` uses **NIST ACVP vectors** (`mvp/tests/data/pqc_kat.json`, copied unmodified from usnistgov/ACVP-Server): ML-KEM-768 and ML-KEM-1024 **decapsulation** (dk + ciphertext must give the expected secret), ML-DSA-65 and ML-DSA-87 **verification** of NIST's expected signatures (external, pure, empty context), and two ACVP "must fail" signatures that must be rejected.
* Not covered by KATs, because aws-lc-rs offers no deterministic key generation or fixed-randomness encapsulation for ML-KEM and no context string for ML-DSA: key generation, encapsulation and signing are covered by round-trip, size and tamper tests in `mvp/src/pqc.rs`. AES-256-GCM has a KAT (McGrew-Viega test case 14). HKDF-SHA384 and the sealed-box framing have **no** external vectors (the framing is ours).
* `mvp/tests/pqc_cli.rs` runs the CLI end to end; the five bindings each have a smoke test (`mvp/bindings/test-all.sh`).

## Browser playground (`/playground`): why it is server-side

The goal was to run these functions in the browser as WebAssembly. That was tried and **is not feasible here**: aws-lc-sys does not build for
`wasm32-unknown-unknown` (the C compile of aws-lc fails with clang 21; there is no libc or entropy source on that target, and Apple clang has no wasm backend).
No custom crypto was written to get around it. Instead the public server offers a clearly labelled **demo**:

* every operation runs **on the server**, on text the visitor sends over TLS; the page says so and tells visitors not to paste secrets;
* there is **no endpoint that accepts a private key and none that generates one** for a visitor; the server's own demo keys (ML-KEM-1024+X25519 and ML-DSA-87) are random, in memory, replaced at every restart;
* tabs: encrypt to a public key (the server's demo key, or a public key you generated locally), decrypt with the server demo key, verify a signature (your public key or the server demo key), get a demo signature (the server signs a fixed prefix plus your text, so it cannot be read as an endorsement);
* limits: 16 KiB text, 20 calls per second for the whole server, 96 KiB request bodies, no wildcard CORS, a strict Content-Security-Policy, no external scripts or fonts.

Real use is local: the CLI or a binding, where keys never leave your machine.

## Not done

* No independent audit or FIPS-validated module (aws-lc-rs `fips` feature is not enabled).
* No ML-DSA context strings or pre-hash (HashML-DSA); no ML-KEM-512 / ML-DSA-44 (not exposed on purpose).
* No streaming API for large files (the CLI and bindings hold the whole message in memory).
* No WebAssembly build (see above).
