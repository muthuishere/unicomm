// UniComm: HTTPS / HTTP/3 client for Java with a configurable TLS policy (FFM API, JDK 22+, C ABI v2).
// Run with: java --enable-native-access=ALL-UNNAMED ...
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;

/**
 * HTTP client over TLS 1.3 with a configurable key-exchange policy. The default,
 * {@link Policy#HYBRID}, offers post-quantum X25519MLKEM768 first and falls back to
 * classical groups; {@link Policy#PQ_REQUIRED} and {@link Policy#CNSA2} refuse anything else.
 *
 * <pre>
 * UniComm.Response r = UniComm.defaultClient().get("https://example.com/");
 * UniComm c = UniComm.builder().caPath("ca.pem").policy(UniComm.Policy.PQ_REQUIRED).build();
 * UniComm.Response r2 = c.get("https://example.com/", UniComm.Policy.CLASSICAL); // per-request override
 * </pre>
 */
public final class UniComm {
    /** TLS key-exchange policy. HYBRID is the default. */
    public enum Policy {
        HYBRID("hybrid"), PQ_REQUIRED("pq-required"), CNSA2("cnsa2"), CLASSICAL("classical");
        private final String wire;
        Policy(String wire) { this.wire = wire; }
        /** Wire value sent to the native core, e.g. "pq-required". */
        public String wire() { return wire; }
        public static Policy fromWire(String s) {
            for (Policy p : values()) if (p.wire.equals(s)) return p;
            throw new IllegalArgumentException("unknown policy: " + s);
        }
    }

    /** Policy wire values. */
    public static final String POLICY_HYBRID = "hybrid", POLICY_PQ_REQUIRED = "pq-required", POLICY_CNSA2 = "cnsa2", POLICY_CLASSICAL = "classical";

    /** Back-compat alias kept for the old profile option: DEFAULT maps to HYBRID, CNSA2 to CNSA2. */
    public enum Profile { DEFAULT, CNSA2; Policy policy() { return this == CNSA2 ? Policy.CNSA2 : Policy.HYBRID; } }

    /** Stable error codes. */
    public static final String PQ_REQUIRED = "PQ_REQUIRED", TLS_HANDSHAKE = "TLS_HANDSHAKE", CERT_UNTRUSTED = "CERT_UNTRUSTED",
            TIMEOUT = "TIMEOUT", BAD_INPUT = "BAD_INPUT", CONNECT = "CONNECT", HTTP = "HTTP", LIBRARY = "LIBRARY";

    /** Every failure. code() is stable, hint() says how to fix it. */
    public static final class UniCommException extends RuntimeException {
        private final String code, hint;
        public UniCommException(String code, String message, String hint) {
            super(hint == null || hint.isEmpty() ? code + ": " + message : code + ": " + message + " (hint: " + hint + ")");
            this.code = code; this.hint = hint == null ? "" : hint;
        }
        public String code() { return code; }
        public String hint() { return hint; }
    }

    public record Response(int status, Map<String, String> headers, String body, String protocol,
                           String keyExchange, String cipher, String profile, String policy, boolean postQuantum) {
        public String text() { return body; }
        /** Parsed body: Map, List, String, Double, Boolean or null. */
        public Object json() { return Json.parse(body); }
    }

    public record VersionInfo(int abi, String version, List<String> policies, String defaultPolicy,
                              List<String> profiles, Map<String, String> keyExchange) {}

    public static final class Builder {
        private String caPath; private Policy policy = Policy.HYBRID; private boolean http3; private Duration timeout;
        private final Map<String, String> headers = new LinkedHashMap<>();
        /** Extra PEM CA trusted in addition to the OS store. */
        public Builder caPath(String p) { caPath = p; return this; }
        /** TLS policy for this client (default HYBRID). */
        public Builder policy(Policy p) { policy = Objects.requireNonNull(p); return this; }
        /** Old profile option; mapped to a policy. */
        public Builder profile(Profile p) { policy = Objects.requireNonNull(p).policy(); return this; }
        public Builder http3(boolean on) { http3 = on; return this; }
        public Builder timeout(Duration d) { timeout = d; return this; }
        public Builder header(String k, String v) { headers.put(k, v); return this; }
        public UniComm build() { return new UniComm(this); }
    }

    private final String caPath; private final Policy policy; private final boolean http3; private final Duration timeout;
    private final Map<String, String> headers;
    private UniComm(Builder b) { caPath = b.caPath; policy = b.policy; http3 = b.http3; timeout = b.timeout; headers = Map.copyOf(b.headers); }

    public static Builder builder() { return new Builder(); }
    private static final UniComm DEFAULT = builder().build();
    /** Default (hybrid) policy, OS trust store. */
    public static UniComm defaultClient() { return DEFAULT; }

    public Response get(String url) { return send("GET", url, null, Map.of(), null); }
    /** GET with a per-request policy override. */
    public Response get(String url, Policy policy) { return send("GET", url, null, Map.of(), policy); }
    public Response post(String url, String body, String contentType) { return send("POST", url, body, Map.of("content-type", contentType), null); }
    public Response post(String url, String body, String contentType, Policy policy) { return send("POST", url, body, Map.of("content-type", contentType), policy); }

    public Response send(String method, String url, String body, Map<String, String> extraHeaders) { return send(method, url, body, extraHeaders, null); }

    /** @param policyOverride per-request policy, or null to use the client's policy */
    public Response send(String method, String url, String body, Map<String, String> extraHeaders, Policy policyOverride) {
        Policy pol = policyOverride != null ? policyOverride : policy;
        if (url == null || !url.toLowerCase(Locale.ROOT).startsWith("https://"))
            throw new UniCommException(BAD_INPUT, "url must start with https:// (got " + url + ")",
                    "UniComm only speaks TLS 1.3; use an https:// URL");
        Map<String, String> h = new LinkedHashMap<>(headers); h.putAll(extraHeaders);
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("url", url); o.put("method", method.toUpperCase(Locale.ROOT)); o.put("headers", h); o.put("http3", http3);
        o.put("ca_path", caPath); o.put("policy", pol.wire());
        if (body != null && !body.isEmpty()) o.put("body", body);
        if (timeout != null) o.put("timeout_ms", timeout.toMillis());
        Native n = Native.get();
        String s;
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.ADDRESS);
            int rc = (int) n.request.invokeExact(a.allocateFrom(Json.write(o)), out);
            s = n.take(out.get(ValueLayout.ADDRESS, 0));
        } catch (UniCommException e) { throw e; } catch (Throwable t) { throw new UniCommException(HTTP, t.toString(), ""); }
        @SuppressWarnings("unchecked") Map<String, Object> r = (Map<String, Object>) Json.parse(s.isEmpty() ? "{\"ok\":false,\"error\":\"empty reply\"}" : s);
        if (!Boolean.TRUE.equals(r.get("ok")))
            throw new UniCommException(str(r.get("error_code"), HTTP), str(r.get("error"), "request failed"), str(r.get("hint"), ""));
        Map<String, String> hd = new LinkedHashMap<>();
        if (r.get("headers") instanceof Map<?, ?> m) m.forEach((k, v) -> hd.put(String.valueOf(k), String.valueOf(v)));
        return new Response(((Number) r.get("status")).intValue(), hd, str(r.get("body"), ""), str(r.get("protocol"), ""),
                str(r.get("key_exchange"), ""), str(r.get("cipher"), ""), str(r.get("profile"), pol.wire()),
                str(r.get("policy"), pol.wire()), Boolean.TRUE.equals(r.get("post_quantum")));
    }

    @SuppressWarnings("unchecked")
    public static VersionInfo version() {
        Native n = Native.get();
        String s;
        try { s = n.take((MemorySegment) n.version.invokeExact()); } catch (Throwable t) { throw new UniCommException(LIBRARY, t.toString(), ""); }
        Map<String, Object> v = (Map<String, Object>) Json.parse(s);
        Map<String, String> kx = new LinkedHashMap<>();
        ((Map<String, Object>) v.get("key_exchange")).forEach((k, x) -> kx.put(k, String.valueOf(x)));
        List<String> profiles = new ArrayList<>();
        for (Object p : (List<Object>) v.get("profiles")) profiles.add(String.valueOf(p));
        List<String> policies = new ArrayList<>();
        if (v.get("policies") instanceof List<?> pl) for (Object p : pl) policies.add(String.valueOf(p));
        return new VersionInfo(((Number) v.get("abi")).intValue(), str(v.get("version"), ""), policies,
                str(v.get("default_policy"), "hybrid"), profiles, kx);
    }

    /** One post-quantum operation as JSON in, JSON out (used by Pqc.java). */
    static String pqcCall(String opJson) {
        Native n = Native.get();
        if (n.pqc == null) throw new UniCommException(LIBRARY, "native core has no uni_pqc_json", "rebuild the core: cargo build --release in mvp/");
        try (Arena a = Arena.ofConfined()) {
            MemorySegment out = a.allocate(ValueLayout.ADDRESS);
            int rc = (int) n.pqc.invokeExact(a.allocateFrom(opJson), out);
            return n.take(out.get(ValueLayout.ADDRESS, 0));
        } catch (UniCommException e) { throw e; } catch (Throwable t) { throw new UniCommException(LIBRARY, t.toString(), ""); }
    }

    private static String str(Object o, String dflt) { return o == null ? dflt : String.valueOf(o); }

    private static final class Native {
        private static Native instance;
        final MethodHandle free, request, version, pqc; // pqc is null when the core predates uni_pqc_json
        static synchronized Native get() { if (instance == null) instance = new Native(); return instance; }

        private Native() {
            String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
            String file = os.contains("win") ? "unicomm_core.dll" : os.contains("mac") ? "libunicomm_core.dylib" : "libunicomm_core.so";
            List<Path> c = new ArrayList<>();
            String env = System.getenv("UNICOMM_LIB");
            if (env != null && !env.isEmpty()) c.add(Path.of(env));
            else {
                try { c.add(Path.of(UniComm.class.getProtectionDomain().getCodeSource().getLocation().toURI()).getParent().resolve(file)); } catch (Exception ignored) {}
                for (Path d = Path.of("").toAbsolutePath(); d != null; d = d.getParent()) {
                    c.add(d.resolve("target/release").resolve(file)); c.add(d.resolve("mvp/target/release").resolve(file));
                }
            }
            Path p = c.stream().filter(Files::isRegularFile).findFirst().orElseThrow(() -> new UniCommException(LIBRARY,
                    "native library " + file + " not found", "build it with 'cargo build --release' in mvp/, or set UNICOMM_LIB to its full path"));
            Linker l = Linker.nativeLinker();
            SymbolLookup lib = SymbolLookup.libraryLookup(p, Arena.global());
            MethodHandle abi = l.downcallHandle(lib.find("uni_abi_version").orElseThrow(), FunctionDescriptor.of(ValueLayout.JAVA_INT));
            int v;
            try { v = (int) abi.invokeExact(); } catch (Throwable t) { throw new UniCommException(LIBRARY, t.toString(), ""); }
            if (v < 2 || lib.find("uni_request_json").isEmpty())
                throw new UniCommException(LIBRARY, "native core ABI " + v + " is too old (need 2): " + p, "rebuild the core: cargo build --release in mvp/");
            free = l.downcallHandle(lib.find("uni_string_free").orElseThrow(), FunctionDescriptor.ofVoid(ValueLayout.ADDRESS));
            request = l.downcallHandle(lib.find("uni_request_json").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS));
            version = l.downcallHandle(lib.find("uni_version_json").orElseThrow(), FunctionDescriptor.of(ValueLayout.ADDRESS));
            pqc = lib.find("uni_pqc_json").map(s -> l.downcallHandle(s,
                    FunctionDescriptor.of(ValueLayout.JAVA_INT, ValueLayout.ADDRESS, ValueLayout.ADDRESS))).orElse(null);
        }

        String take(MemorySegment p) throws Throwable {
            if (p.equals(MemorySegment.NULL)) return "";
            String s = p.reinterpret(Long.MAX_VALUE).getString(0);
            free.invokeExact(p);
            return s;
        }
    }

    /** Minimal JSON reader/writer so the binding has no dependencies. */
    static final class Json {
        private final String s; private int i;
        private Json(String s) { this.s = s; }
        static Object parse(String s) { Json j = new Json(s); Object v = j.value(); return v; }

        private void ws() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }
        private Object value() {
            ws();
            char c = s.charAt(i);
            if (c == '{') { i++; Map<String, Object> m = new LinkedHashMap<>(); ws();
                if (s.charAt(i) == '}') { i++; return m; }
                while (true) { ws(); String k = string(); ws(); i++; m.put(k, value()); ws(); if (s.charAt(i++) == '}') return m; } }
            if (c == '[') { i++; List<Object> l = new ArrayList<>(); ws();
                if (s.charAt(i) == ']') { i++; return l; }
                while (true) { l.add(value()); ws(); if (s.charAt(i++) == ']') return l; } }
            if (c == '"') return string();
            if (s.startsWith("true", i)) { i += 4; return true; }
            if (s.startsWith("false", i)) { i += 5; return false; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int st = i; while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            return Double.parseDouble(s.substring(st, i));
        }
        private String string() {
            StringBuilder b = new StringBuilder(); i++;
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') return b.toString();
                if (c != '\\') { b.append(c); continue; }
                char e = s.charAt(i++);
                switch (e) {
                    case 'n' -> b.append('\n'); case 't' -> b.append('\t'); case 'r' -> b.append('\r');
                    case 'b' -> b.append('\b'); case 'f' -> b.append('\f');
                    case 'u' -> { b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; }
                    default -> b.append(e);
                }
            }
        }
        static String write(Object o) {
            if (o == null) return "null";
            if (o instanceof Boolean || o instanceof Number) return o.toString();
            if (o instanceof Map<?, ?> m) { StringJoiner j = new StringJoiner(",", "{", "}");
                m.forEach((k, v) -> j.add(quote(String.valueOf(k)) + ":" + write(v))); return j.toString(); }
            return quote(String.valueOf(o));
        }
        private static String quote(String v) {
            StringBuilder b = new StringBuilder("\"");
            for (char c : v.toCharArray()) {
                if (c == '"' || c == '\\') b.append('\\').append(c);
                else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                else b.append(c);
            }
            return b.append('"').toString();
        }
    }
}
