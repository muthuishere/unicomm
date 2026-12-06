// Smoke test for Pqc.java. Run in this folder: java --enable-native-access=ALL-UNNAMED PqcTest.java (JDK 22+; needs the native core built in mvp/).
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public class PqcTest {
    static int failed = 0;
    static byte[] u(String s) { return s.getBytes(StandardCharsets.UTF_8); }
    static void ok(boolean c, String m) { if (!c) throw new AssertionError(m); }
    static void code(String code, Runnable r) {
        try { r.run(); } catch (Pqc.PqcException e) { if (e.code().equals(code)) return; throw new AssertionError("got " + e.code() + ", wanted " + code); }
        throw new AssertionError("expected PqcException " + code);
    }
    static void check(String name, Runnable r) {
        try { r.run(); System.out.println("PASS " + name); } catch (Throwable t) { failed++; System.out.println("FAIL " + name + ": " + t); }
    }

    public static void main(String[] args) {
        check("kem", () -> {
            for (String alg : new String[] { Pqc.MLKEM768, Pqc.MLKEM1024 }) {
                Pqc.KeyPair kp = Pqc.keyGen(alg);
                Pqc.Encapsulation e = Pqc.kemEncapsulate(alg, kp.publicKey());
                ok(Arrays.equals(Pqc.kemDecapsulate(alg, kp.privateKey(), e.ciphertext()), e.sharedSecret()) && e.sharedSecret().length == 32, alg + " secrets differ");
            }
            code("BAD_KEY", () -> Pqc.kemEncapsulate(Pqc.MLKEM1024, Pqc.keyGen(Pqc.MLKEM768).publicKey()));
        });
        check("sign", () -> {
            for (String alg : new String[] { Pqc.MLDSA65, Pqc.MLDSA87 }) {
                Pqc.KeyPair kp = Pqc.keyGen(alg);
                byte[] sig = Pqc.sign(alg, kp.privateKey(), u("hello"));
                ok(Pqc.verify(alg, kp.publicKey(), u("hello"), sig), alg + " valid signature rejected");
                ok(!Pqc.verify(alg, kp.publicKey(), u("hellp"), sig), alg + " modified message accepted");
            }
            code("BAD_KEY", () -> Pqc.verify(Pqc.MLDSA87, new byte[] { 1 }, new byte[0], new byte[0]));
        });
        check("aes", () -> {
            byte[] k = Pqc.newAesKey();
            byte[] s = Pqc.aesSeal(k, u("secret"), u("ctx"));
            ok(new String(Pqc.aesOpen(k, s, u("ctx")), StandardCharsets.UTF_8).equals("secret"), "round trip");
            code("AUTH_FAILED", () -> Pqc.aesOpen(k, s, u("other")));
        });
        check("box", () -> {
            for (String alg : new String[] { Pqc.MLKEM1024, Pqc.MLKEM1024_X25519 }) {
                Pqc.KeyPair kp = Pqc.keyGen(alg);
                byte[] s = Pqc.boxEncrypt(alg, kp.publicKey(), u("hi there"), u("a"));
                ok(new String(Pqc.boxDecrypt(kp.privateKey(), s, u("a")), StandardCharsets.UTF_8).equals("hi there"), alg + " round trip");
                code("AUTH_FAILED", () -> Pqc.boxDecrypt(kp.privateKey(), s, u("b")));
                s[s.length - 1] ^= 1;
                code("AUTH_FAILED", () -> Pqc.boxDecrypt(kp.privateKey(), s, u("a")));
            }
            ok(Pqc.algorithms().size() >= 6, "algorithms");
        });
        System.exit(failed == 0 ? 0 : 1);
    }
}
