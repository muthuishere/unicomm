// Smoke test for pqc.ts. Run: node pqc_test.ts (Node 24; needs koffi via npm install, and the native core built in mvp/).
import assert from "node:assert/strict";
import * as pqc from "./pqc.ts";

const enc = (s: string) => new TextEncoder().encode(s);
const code = (fn: () => unknown, c: string) => assert.throws(fn, (e: any) => e instanceof pqc.PqcError && e.code === c);

for (const alg of [pqc.MLKEM768, pqc.MLKEM1024]) {
  const kp = pqc.keygen(alg);
  const { ciphertext, sharedSecret } = pqc.kemEncapsulate(alg, kp.publicKey);
  assert.deepEqual(pqc.kemDecapsulate(alg, kp.privateKey, ciphertext), sharedSecret);
}
code(() => pqc.kemEncapsulate(pqc.MLKEM1024, pqc.keygen(pqc.MLKEM768).publicKey), "BAD_KEY");
console.log("PASS kem");

for (const alg of [pqc.MLDSA65, pqc.MLDSA87]) {
  const kp = pqc.keygen(alg);
  const sig = pqc.sign(alg, kp.privateKey, enc("hello"));
  assert.equal(pqc.verify(alg, kp.publicKey, enc("hello"), sig), true);
  assert.equal(pqc.verify(alg, kp.publicKey, enc("hellp"), sig), false);
}
code(() => pqc.verify(pqc.MLDSA87, new Uint8Array([1]), new Uint8Array(), new Uint8Array()), "BAD_KEY");
console.log("PASS sign");

const key = pqc.newAesKey();
const sealed = pqc.aesSeal(key, enc("secret"), enc("ctx"));
assert.equal(pqc.aesOpen(key, sealed, enc("ctx")).toString(), "secret");
code(() => pqc.aesOpen(key, sealed, enc("other")), "AUTH_FAILED");
console.log("PASS aes");

for (const alg of [pqc.MLKEM1024, pqc.MLKEM1024_X25519]) {
  const kp = pqc.keygen(alg);
  const s = pqc.boxEncrypt(kp.publicKey, enc("hi there"), enc("a"), alg);
  assert.equal(pqc.boxDecrypt(kp.privateKey, s, enc("a")).toString(), "hi there");
  code(() => pqc.boxDecrypt(kp.privateKey, s, enc("b")), "AUTH_FAILED");
  s[s.length - 1] ^= 1;
  code(() => pqc.boxDecrypt(kp.privateKey, s, enc("a")), "AUTH_FAILED");
}
assert.ok(pqc.algorithms().length >= 6);
console.log("PASS box");
