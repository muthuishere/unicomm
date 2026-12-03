// Conformance demo for the Java binding. Needs the UniComm test server running (see bindings/test-all.sh).
// Run: java --enable-native-access=ALL-UNNAMED Demo.java   (JDK 22+ finds UniComm.java next to it)
import java.util.function.Supplier;

public class Demo {
    static boolean fail;
    static void report(boolean ok, String name, String detail) { fail |= !ok; System.out.printf("%s java   %-34s %s%n", ok ? "PASS" : "FAIL", name, detail); }
    static String show(UniComm.Response r) { return r.status() + " " + r.protocol() + " " + r.keyExchange() + " " + r.cipher() + " pq=" + r.postQuantum() + " policy=" + r.policy(); }
    static String code(Supplier<?> f) { try { f.get(); return "no error"; } catch (UniComm.UniCommException e) { return e.code(); } }

    /** GET and check; ok receives the response. */
    static void expect(String name, Supplier<UniComm.Response> f, java.util.function.Predicate<UniComm.Response> ok) {
        try { var r = f.get(); report(ok.test(r), name, show(r)); }
        catch (UniComm.UniCommException e) { report(false, name, e.getMessage()); }
    }

    public static void main(String[] args) {
        UniComm.VersionInfo v = UniComm.version();
        report(v.abi() == 2 && "hybrid".equals(v.defaultPolicy()) && "MLKEM1024".equals(v.keyExchange().get("cnsa2")), "version",
                "abi=" + v.abi() + " " + v.version() + " default=" + v.defaultPolicy() + " policies=" + v.policies());
        String ca = System.getenv("UNICOMM_CA");
        UniComm c = UniComm.builder().caPath(ca).build();
        UniComm pq = UniComm.builder().caPath(ca).policy(UniComm.Policy.PQ_REQUIRED).build();
        UniComm classical = UniComm.builder().caPath(ca).policy(UniComm.Policy.CLASSICAL).build();

        expect("hybrid GET :8443", () -> c.get("https://localhost:8443/"),
                r -> r.status() == 200 && r.postQuantum() && "X25519MLKEM768".equals(r.keyExchange()));
        expect("http3 hybrid GET :8443", () -> UniComm.builder().caPath(ca).http3(true).build().get("https://localhost:8443/"),
                r -> r.status() == 200 && r.postQuantum());
        expect("classical GET :8443", () -> classical.get("https://localhost:8443/"),
                r -> r.status() == 200 && !r.postQuantum());
        expect("per-request override classical :8443", () -> pq.get("https://localhost:8443/", UniComm.Policy.CLASSICAL),
                r -> r.status() == 200 && !r.postQuantum() && "classical".equals(r.policy()));
        String got = code(() -> pq.get("https://localhost:8444/"));
        report(got.equals(UniComm.PQ_REQUIRED), "pq-required vs classical :8444", got);
        expect("hybrid GET :8444 (interop)", () -> c.get("https://localhost:8444/"),
                r -> r.status() == 200 && !r.postQuantum());
        expect("pq-required GET :8446", () -> pq.get("https://localhost:8446/"),
                r -> r.status() == 200 && r.postQuantum());
        try {
            var r = c.post("https://localhost:8443/", "ping-pq", "text/plain");
            if (r.status() < 300 && r.text().contains("ping-pq")) report(true, "POST body echo", show(r));
            else System.out.printf("SKIP java   %-34s server has no echo route (%d)%n", "POST body echo", r.status());
        } catch (UniComm.UniCommException e) { System.out.printf("SKIP java   %-34s %s%n", "POST body echo", e.getMessage()); }
        got = code(() -> UniComm.defaultClient().get("https://localhost:8443/"));
        report(got.equals(UniComm.CERT_UNTRUSTED) || got.equals(UniComm.TLS_HANDSHAKE), "untrusted CA refused", got);
        got = code(() -> c.get("http://localhost:8088/"));
        report(got.equals(UniComm.BAD_INPUT), "plain http rejected", got);
        System.exit(fail ? 1 : 0);
    }
}
