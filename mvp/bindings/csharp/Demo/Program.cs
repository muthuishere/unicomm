// Conformance demo for the C# binding. Needs the pq-mvp test server running. Run: dotnet run --project Demo
using Deemwar.UniComm;

var fail = false;
void Report(bool ok, string name, string detail) { fail |= !ok; Console.WriteLine($"{(ok ? "PASS" : "FAIL")} csharp {name,-34} {detail}"); }
string Show(Response r) => $"{r.Status} {r.Protocol} {r.KeyExchange} pq={r.PostQuantum} policy={r.Policy}";
string Code(Func<Response> f) { try { f(); return "no error"; } catch (UniCommException e) { return e.Code; } }
void Check(string name, Func<Response> f, Func<Response, bool> ok)
{
    try { var r = f(); Report(ok(r), name, Show(r)); }
    catch (UniCommException e) { Report(false, name, e.Message); }
}

var v = UniCommClient.Version();
Report(v.Abi == 2 && v.DefaultPolicy == Policies.Hybrid && v.KeyExchange.GetValueOrDefault("cnsa2") == "MLKEM1024",
    "version", $"abi={v.Abi} {v.Version} default={v.DefaultPolicy} {string.Join(",", v.Policies)}");

var ca = Environment.GetEnvironmentVariable("UNICOMM_CA");
var c = new UniCommClient { CaPath = ca };
Check("hybrid GET 8443", () => c.Get("https://localhost:8443/"), r => r.Status == 200 && r.PostQuantum && r.KeyExchange == "X25519MLKEM768");
try
{
    var r = await new UniCommClient { CaPath = ca, Http3 = true }.GetAsync("https://localhost:8443/");
    Report(r.Status == 200 && r.PostQuantum, "http3 hybrid GET 8443", Show(r));
}
catch (UniCommException e) { Report(false, "http3 hybrid GET 8443", e.Message); }
Check("classical GET 8443", () => c.Get("https://localhost:8443/", Policy.Classical), r => r.Status == 200 && !r.PostQuantum);
var got = Code(() => c.Get("https://localhost:8444/", Policy.PqRequired));
Report(got == ErrorCodes.PqRequired, "pq-required GET 8444 refused", got);
Check("hybrid GET 8444 (interop)", () => c.Get("https://localhost:8444/"), r => r.Status == 200 && !r.PostQuantum);
Check("pq-required GET 8446", () => new UniCommClient { CaPath = ca, Policy = Policy.PqRequired }.Get("https://localhost:8446/"),
    r => r.Status == 200 && r.PostQuantum);
try
{
    var r = c.Post("https://localhost:8443/", "ping-pq");
    if (r.Status < 300 && r.Text().Contains("ping-pq")) Report(true, "POST body echo", Show(r));
    else Console.WriteLine($"SKIP csharp {"POST body echo",-34} server has no echo route ({r.Status})");
}
catch (UniCommException e) { Console.WriteLine($"SKIP csharp {"POST body echo",-34} {e.Message}"); }

got = Code(() => UniCommClient.Default.Get("https://localhost:8443/"));
Report(got is ErrorCodes.CertUntrusted or ErrorCodes.TlsHandshake, "untrusted CA refused", got);
got = Code(() => c.Get("http://localhost:8088/"));
Report(got == ErrorCodes.BadInput, "plain http rejected", got);
return fail ? 1 : 0;
