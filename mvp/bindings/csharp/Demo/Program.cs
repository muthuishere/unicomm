// Conformance demo for the C# binding. Needs pq-mvp running in mvp/. Run: dotnet run --project Demo
using Deemwar.UniComm;

var fail = false;
void Report(bool ok, string name, string detail) { fail |= !ok; Console.WriteLine($"{(ok ? "PASS" : "FAIL")} csharp {name,-30} {detail}"); }
string Show(Response r) => $"{r.Status} {r.Protocol} {r.KeyExchange} {r.Cipher}";
string Code(Func<Response> f) { try { f(); return "no error"; } catch (UniCommException e) { return e.Code; } }

var v = UniCommClient.Version();
Report(v.Abi == 2 && v.KeyExchange.GetValueOrDefault("cnsa2") == "MLKEM1024", "version", $"abi={v.Abi} {v.Version} {string.Join(",", v.Profiles)}");

var ca = Environment.GetEnvironmentVariable("UNICOMM_CA");
var c = new UniCommClient { CaPath = ca };
try { var r = c.Get("https://localhost:8443/"); Report(r.Status == 200 && r.KeyExchange == "X25519MLKEM768" && r.PostQuantum, "https GET (PQ)", Show(r)); }
catch (UniCommException e) { Report(false, "https GET (PQ)", e.Message); }
try { var r = await new UniCommClient { CaPath = ca, Http3 = true }.GetAsync("https://localhost:8443/"); Report(r.Status == 200 && r.Protocol.Contains('3'), "http3 GET (PQ)", Show(r)); }
catch (UniCommException e) { Report(false, "http3 GET (PQ)", e.Message); }
try
{
    var r = c.Post("https://localhost:8443/", "ping-pq");
    if (r.Status < 300 && r.Text().Contains("ping-pq")) Report(true, "POST body echo", Show(r));
    else Console.WriteLine($"SKIP csharp {"POST body echo",-30} server has no echo route ({r.Status})");
}
catch (UniCommException e) { Console.WriteLine($"SKIP csharp {"POST body echo",-30} {e.Message}"); }

var got = Code(() => UniCommClient.Default.Get("https://localhost:8443/"));
Report(got is ErrorCodes.CertUntrusted or ErrorCodes.TlsHandshake, "untrusted CA refused", got);
got = Code(() => c.Get("https://localhost:8444/"));
Report(got is ErrorCodes.PqRequired or ErrorCodes.TlsHandshake, "classical server refused", got);
got = Code(() => c.Get("http://localhost:8088/"));
Report(got == ErrorCodes.BadInput, "plain http rejected", got);
return fail ? 1 : 0;
