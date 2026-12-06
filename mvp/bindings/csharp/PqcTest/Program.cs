// Smoke test for Deemwar.UniComm.Pqc. Run: dotnet run --project PqcTest (needs the native core built in mvp/). Exit code 1 on failure.
using System.Text;
using Deemwar.UniComm;

var failed = 0;
void Check(string name, Action a)
{
    try { a(); Console.WriteLine("PASS " + name); }
    catch (Exception e) { failed++; Console.WriteLine("FAIL " + name + ": " + e.Message); }
}
void True(bool c, string m) { if (!c) throw new Exception(m); }
void Code(string code, Action a)
{
    try { a(); }
    catch (PqcException e) when (e.Code == code) { return; }
    throw new Exception("expected PqcException " + code);
}
byte[] U(string s) => Encoding.UTF8.GetBytes(s);

Check("kem", () =>
{
    foreach (var alg in new[] { Pqc.MlKem768, Pqc.MlKem1024 })
    {
        var kp = Pqc.KeyGen(alg);
        var (ct, ss) = Pqc.KemEncapsulate(alg, kp.PublicKey);
        True(Pqc.KemDecapsulate(alg, kp.PrivateKey, ct).SequenceEqual(ss) && ss.Length == 32, alg + " secrets differ");
    }
    Code("BAD_KEY", () => Pqc.KemEncapsulate(Pqc.MlKem1024, Pqc.KeyGen(Pqc.MlKem768).PublicKey));
});
Check("sign", () =>
{
    foreach (var alg in new[] { Pqc.MlDsa65, Pqc.MlDsa87 })
    {
        var kp = Pqc.KeyGen(alg);
        var sig = Pqc.Sign(alg, kp.PrivateKey, U("hello"));
        True(Pqc.Verify(alg, kp.PublicKey, U("hello"), sig), alg + " valid signature rejected");
        True(!Pqc.Verify(alg, kp.PublicKey, U("hellp"), sig), alg + " modified message accepted");
    }
    Code("BAD_KEY", () => Pqc.Verify(Pqc.MlDsa87, [1], [], []));
});
Check("aes", () =>
{
    var k = Pqc.NewAesKey();
    var s = Pqc.AesSeal(k, U("secret"), U("ctx"));
    True(Encoding.UTF8.GetString(Pqc.AesOpen(k, s, U("ctx"))) == "secret", "round trip");
    Code("AUTH_FAILED", () => Pqc.AesOpen(k, s, U("other")));
});
Check("box", () =>
{
    foreach (var alg in new[] { Pqc.MlKem1024, Pqc.MlKem1024X25519 })
    {
        var kp = Pqc.KeyGen(alg);
        var s = Pqc.BoxEncrypt(kp.PublicKey, U("hi there"), U("a"), alg);
        True(Encoding.UTF8.GetString(Pqc.BoxDecrypt(kp.PrivateKey, s, U("a"))) == "hi there", alg + " round trip");
        Code("AUTH_FAILED", () => Pqc.BoxDecrypt(kp.PrivateKey, s, U("b")));
        s[^1] ^= 1;
        Code("AUTH_FAILED", () => Pqc.BoxDecrypt(kp.PrivateKey, s, U("a")));
    }
    True(Pqc.Algorithms().Count >= 6, "algorithms");
});
return failed == 0 ? 0 : 1;
