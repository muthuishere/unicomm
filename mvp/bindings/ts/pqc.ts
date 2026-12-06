// Post-quantum primitives for Node.js: ML-KEM, ML-DSA, AES-256-GCM and a hybrid sealed box.
// All cryptography runs inside the UniComm Rust core (aws-lc-rs); this file only calls uni_pqc_json. PROTOTYPE: not audited.
// Binary values are Uint8Array / Buffer (base64 on the wire). Errors throw PqcError with a stable code.
import { pqcCall } from "./unicomm.ts";

export const MLKEM768 = "ml-kem-768";
export const MLKEM1024 = "ml-kem-1024";
export const MLKEM1024_X25519 = "ml-kem-1024+x25519"; // sealed box only
export const MLDSA65 = "ml-dsa-65";
export const MLDSA87 = "ml-dsa-87";

export type PqcErrorCode = "BAD_INPUT" | "BAD_KEY" | "AUTH_FAILED" | "CRYPTO";

export class PqcError extends Error {
  readonly code: PqcErrorCode;
  readonly hint: string;
  constructor(code: PqcErrorCode, message: string, hint = "") {
    super(hint ? code + ": " + message + " (hint: " + hint + ")" : code + ": " + message);
    this.name = "PqcError";
    this.code = code;
    this.hint = hint;
  }
}

/** ML-DSA private keys are PKCS#8 DER (seed form); ML-KEM private keys are the FIPS 203 decapsulation key. */
export interface KeyPair { alg: string; publicKey: Buffer; privateKey: Buffer }

const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
const unb64 = (r: Record<string, any>, k: string): Buffer => Buffer.from(r[k] as string, "base64");

function call(op: Record<string, unknown>): Record<string, any> {
  const r = pqcCall(op);
  if (!r.ok) throw new PqcError((r.error_code ?? "CRYPTO") as PqcErrorCode, r.error ?? "failed", r.hint ?? "");
  return r;
}

/** Every algorithm with sizes, standard and CNSA 2.0 status. */
export function algorithms(): Array<Record<string, unknown>> { return call({ op: "algorithms" }).algorithms; }

/** alg: ml-kem-768, ml-kem-1024, ml-kem-1024+x25519, ml-dsa-65 or ml-dsa-87. */
export function keygen(alg: string): KeyPair {
  const r = call({ op: "keygen", alg });
  return { alg: r.alg, publicKey: unb64(r, "public_key"), privateKey: unb64(r, "private_key") };
}

/** 32 random bytes for aesSeal / aesOpen. */
export function newAesKey(): Buffer { return unb64(call({ op: "keygen", alg: "aes-256-gcm" }), "key"); }

export function kemEncapsulate(alg: string, publicKey: Uint8Array): { ciphertext: Buffer; sharedSecret: Buffer } {
  const r = call({ op: "encapsulate", alg, public_key: b64(publicKey) });
  return { ciphertext: unb64(r, "ciphertext"), sharedSecret: unb64(r, "shared_secret") };
}

/** ML-KEM uses implicit rejection: a modified ciphertext gives a different secret, not an error. */
export function kemDecapsulate(alg: string, privateKey: Uint8Array, ciphertext: Uint8Array): Buffer {
  return unb64(call({ op: "decapsulate", alg, private_key: b64(privateKey), ciphertext: b64(ciphertext) }), "shared_secret");
}

/** ML-DSA, FIPS 204 pure mode, empty context. */
export function sign(alg: string, privateKey: Uint8Array, message: Uint8Array): Buffer {
  return unb64(call({ op: "sign", alg, private_key: b64(privateKey), message: b64(message) }), "signature");
}

/** true / false for a well-formed key; throws PqcError(BAD_KEY) for a malformed public key. */
export function verify(alg: string, publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  return call({ op: "verify", alg, public_key: b64(publicKey), message: b64(message), signature: b64(signature) }).valid === true;
}

/** AES-256-GCM with a random nonce. Returns nonce || ciphertext || tag. aad is authenticated, not encrypted. */
export function aesSeal(key: Uint8Array, plaintext: Uint8Array, aad: Uint8Array = new Uint8Array()): Buffer {
  return unb64(call({ op: "aead_seal", key: b64(key), plaintext: b64(plaintext), aad: b64(aad) }), "sealed");
}

export function aesOpen(key: Uint8Array, sealed: Uint8Array, aad: Uint8Array = new Uint8Array()): Buffer {
  return unb64(call({ op: "aead_open", key: b64(key), sealed: b64(sealed), aad: b64(aad) }), "plaintext");
}

/** Seal to a recipient PUBLIC key (ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM). alg must match the key (default ml-kem-1024+x25519). */
export function boxEncrypt(publicKey: Uint8Array, plaintext: Uint8Array, aad: Uint8Array = new Uint8Array(), alg?: string): Buffer {
  const op: Record<string, unknown> = { op: "box_seal", public_key: b64(publicKey), plaintext: b64(plaintext), aad: b64(aad) };
  if (alg) op.alg = alg;
  return unb64(call(op), "sealed");
}

export function boxDecrypt(privateKey: Uint8Array, sealed: Uint8Array, aad: Uint8Array = new Uint8Array()): Buffer {
  return unb64(call({ op: "box_open", private_key: b64(privateKey), sealed: b64(sealed), aad: b64(aad) }), "plaintext");
}
