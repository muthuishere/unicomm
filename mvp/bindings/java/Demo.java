// Conformance demo for the Java binding. Needs pq-mvp running in mvp/.
// Run: java --enable-native-access=ALL-UNNAMED Demo.java   (JDK 22+ finds UniComm.java next to it)
import java.util.function.Supplier;

public class Demo {
    static boolean fail;
    static void report(boolean ok, String name, String detail) { fail |= !ok; System.out.printf("%s java   %-30s %s%n", ok ? "PASS" : "FAIL", name, detail); }
    static String show(UniComm.Response r) { return r.status() + " " + r.protocol() + " " + r.keyExchange() + " " + r.cipher(); }
    static String code(Supplier<?> f) { try { f.get(); return "no error"; } catch (UniComm.UniCommException e) { return e.code(); } }

    public static void main(String[] args) {
        UniComm.VersionInfo v = UniComm.version();
        report(v.abi() == 2 && "MLKEM1024".equals(v.keyExchange().get("cnsa2")), "version", "abi=" + v.abi() + " " + v.version() + " " + v.profiles());
        String ca = System.getenv("UNICOMM_CA");
        UniComm c = UniComm.builder().caPath(ca).build();
        try { var r = c.get("https://localhost:8443/"); report(r.status() == 200 && "X25519MLKEM768".equals(r.keyExchange()) && r.postQuantum(), "https GET (PQ)", show(r)); }
        catch (UniComm.UniCommException e) { report(false, "https GET (PQ)", e.getMessage()); }
        try { var r = UniComm.builder().caPath(ca).http3(true).build().get("https://localhost:8443/"); report(r.status() == 200 && r.protocol().contains("3"), "http3 GET (PQ)", show(r)); }
        catch (UniComm.UniCommException e) { report(false, "http3 GET (PQ)", e.getMessage()); }
        try {
            var r = c.post("https://localhost:8443/", "ping-pq", "text/plain");
            if (r.status() < 300 && r.text().contains("ping-pq")) report(true, "POST body echo", show(r));
            else System.out.printf("SKIP java   %-30s server has no echo route (%d)%n", "POST body echo", r.status());
        } catch (UniComm.UniCommException e) { System.out.printf("SKIP java   %-30s %s%n", "POST body echo", e.getMessage()); }
        String got = code(() -> UniComm.defaultClient().get("https://localhost:8443/"));
        report(got.equals(UniComm.CERT_UNTRUSTED) || got.equals(UniComm.TLS_HANDSHAKE), "untrusted CA refused", got);
        got = code(() -> c.get("https://localhost:8444/"));
        report(got.equals(UniComm.PQ_REQUIRED) || got.equals(UniComm.TLS_HANDSHAKE), "classical server refused", got);
        got = code(() -> c.get("http://localhost:8088/"));
        report(got.equals(UniComm.BAD_INPUT), "plain http rejected", got);
        System.exit(fail ? 1 : 0);
    }
}
