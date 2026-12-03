// UniComm: post-quantum-only HTTPS / HTTP/3 client for .NET (C ABI v2 via LibraryImport).
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Deemwar.UniComm;

/// <summary>Post-quantum profile. Both are post-quantum; there is no classical option.</summary>
public enum Profile { Default, Cnsa2 }

/// <summary>Stable error codes.</summary>
public static class ErrorCodes
{
    public const string PqRequired = "PQ_REQUIRED", TlsHandshake = "TLS_HANDSHAKE", CertUntrusted = "CERT_UNTRUSTED",
        Timeout = "TIMEOUT", BadInput = "BAD_INPUT", Connect = "CONNECT", Http = "HTTP", Library = "LIBRARY";
}

/// <summary>Every failure. Code is stable, Hint says how to fix it.</summary>
public sealed class UniCommException(string code, string message, string hint = "")
    : Exception(string.IsNullOrEmpty(hint) ? $"{code}: {message}" : $"{code}: {message} (hint: {hint})")
{
    public string Code { get; } = code;
    public string Hint { get; } = hint;
}

public sealed record Response(int Status, IReadOnlyDictionary<string, string> Headers, string Body, string Protocol,
    string KeyExchange, string Cipher, string Profile)
{
    public bool PostQuantum => true;
    public string Text() => Body;
    public T? Json<T>() => JsonSerializer.Deserialize<T>(Body);
}

public sealed record VersionInfo(int Abi, string Version, IReadOnlyList<string> Profiles, IReadOnlyDictionary<string, string> KeyExchange);

/// <summary>Holds defaults. new UniCommClient() = default profile, OS trust store, PQ mandatory.</summary>
public sealed class UniCommClient
{
    public string? CaPath { get; init; }
    public Profile Profile { get; init; } = Profile.Default;
    public bool Http3 { get; init; }
    public TimeSpan? Timeout { get; init; }
    public IDictionary<string, string> Headers { get; init; } = new Dictionary<string, string>();

    public static UniCommClient Default { get; } = new();

    public Response Get(string url) => Send("GET", url);
    public Response Post(string url, string body, string contentType = "text/plain") =>
        Send("POST", url, body, new Dictionary<string, string> { ["content-type"] = contentType });
    public Task<Response> GetAsync(string url, CancellationToken ct = default) => Task.Run(() => Get(url), ct);
    public Task<Response> PostAsync(string url, string body, string contentType = "text/plain", CancellationToken ct = default) =>
        Task.Run(() => Post(url, body, contentType), ct);

    public Response Send(string method, string url, string? body = null, IDictionary<string, string>? headers = null)
    {
        if (!url.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            throw new UniCommException(ErrorCodes.BadInput, $"url must start with https:// (got {url})",
                "UniComm only speaks TLS 1.3 with post-quantum key exchange; use an https:// URL");
        Native.EnsureLoaded();
        var h = new JsonObject();
        foreach (var (k, v) in Headers) h[k] = v;
        if (headers != null) foreach (var (k, v) in headers) h[k] = v;
        var opts = new JsonObject
        {
            ["url"] = url, ["method"] = method.ToUpperInvariant(), ["headers"] = h, ["http3"] = Http3,
            ["ca_path"] = CaPath, ["profile"] = Profile == Profile.Cnsa2 ? "cnsa2" : "default",
        };
        if (!string.IsNullOrEmpty(body)) opts["body"] = body;
        if (Timeout is { } t) opts["timeout_ms"] = (long)t.TotalMilliseconds;
        Native.uni_request_json(opts.ToJsonString(), out var p);
        var r = JsonNode.Parse(Native.Take(p) is { Length: > 0 } s ? s : """{"ok":false,"error_code":"HTTP","error":"empty reply"}""")!;
        if (r["ok"]?.GetValue<bool>() != true)
            throw new UniCommException((string?)r["error_code"] ?? ErrorCodes.Http, (string?)r["error"] ?? "request failed", (string?)r["hint"] ?? "");
        var hd = new Dictionary<string, string>();
        if (r["headers"] is JsonObject ho) foreach (var (k, v) in ho) hd[k] = v?.ToString() ?? "";
        return new Response((int)r["status"]!, hd, (string?)r["body"] ?? "", (string?)r["protocol"] ?? "",
            (string?)r["key_exchange"] ?? "", (string?)r["cipher"] ?? "", (string?)r["profile"] ?? "default");
    }

    public static VersionInfo Version()
    {
        Native.EnsureLoaded();
        var v = JsonNode.Parse(Native.Take(Native.uni_version_json()))!;
        return new VersionInfo((int)v["abi"]!, (string)v["version"]!,
            v["profiles"]!.AsArray().Select(x => (string)x!).ToList(),
            v["key_exchange"]!.AsObject().ToDictionary(kv => kv.Key, kv => (string)kv.Value!));
    }
}

internal static partial class Native
{
    const string Lib = "unicomm_core";
    static readonly string FileName = OperatingSystem.IsWindows() ? "unicomm_core.dll"
        : OperatingSystem.IsMacOS() ? "libunicomm_core.dylib" : "libunicomm_core.so";
    static IntPtr handle;
    static UniCommException? loadError;
    static bool checkedAbi;

    [ModuleInitializer]
    internal static void Init() => NativeLibrary.SetDllImportResolver(typeof(Native).Assembly,
        (name, _, _) => name == Lib ? Resolve() : IntPtr.Zero);

    static IEnumerable<string> Candidates()
    {
        var env = Environment.GetEnvironmentVariable("UNICOMM_LIB");
        if (!string.IsNullOrEmpty(env)) { yield return env; yield break; }
        yield return Path.Combine(AppContext.BaseDirectory, FileName);
        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
            for (var d = new DirectoryInfo(start); d != null; d = d.Parent)
            {
                yield return Path.Combine(d.FullName, "target", "release", FileName);
                yield return Path.Combine(d.FullName, "mvp", "target", "release", FileName);
            }
    }

    static IntPtr Resolve()
    {
        if (handle != IntPtr.Zero || loadError != null) return handle;
        var p = Candidates().FirstOrDefault(File.Exists);
        if (p == null || !NativeLibrary.TryLoad(p, out handle))
            loadError = new UniCommException(ErrorCodes.Library, $"native library {FileName} not found",
                "build it with 'cargo build --release' in mvp/, or set UNICOMM_LIB to its full path");
        return handle;
    }

    internal static void EnsureLoaded()
    {
        if (checkedAbi) return;
        Resolve();
        if (loadError != null) throw loadError;
        var abi = uni_abi_version();
        if (abi < 2) throw new UniCommException(ErrorCodes.Library, $"native core ABI {abi} is too old (need 2)",
            "rebuild the core: cargo build --release in mvp/");
        checkedAbi = true;
    }

    internal static string Take(IntPtr p)
    {
        if (p == IntPtr.Zero) return "";
        try { return Marshal.PtrToStringUTF8(p) ?? ""; } finally { uni_string_free(p); }
    }

    [LibraryImport(Lib)] internal static partial int uni_abi_version();
    [LibraryImport(Lib)] internal static partial void uni_string_free(IntPtr p);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] internal static partial int uni_request_json(string opts, out IntPtr json);
    [LibraryImport(Lib)] internal static partial IntPtr uni_version_json();
}
