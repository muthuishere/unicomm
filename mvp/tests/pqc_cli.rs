//! End-to-end test of `unicomm pqc` (files, base64): keygen, encrypt/decrypt, sign/verify, and the failure paths.
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output { Command::new(env!("CARGO_BIN_EXE_unicomm")).args(args).output().unwrap() }
fn ok(args: &[&str]) { let o = run(args); assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr)); }
fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("unicomm-pqc-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d); std::fs::create_dir_all(&d).unwrap(); d
}

#[test]
fn encrypt_decrypt_all_key_types() {
    let d = tmp("enc");
    let (plain, p) = (d.join("plain.txt"), |s: &str| d.join(s).to_string_lossy().to_string());
    std::fs::write(&plain, b"post-quantum hello\n").unwrap();
    for alg in ["ml-kem-1024", "ml-kem-1024+x25519"] {
        let base = p(&format!("k-{}", alg.replace('+', "-")));
        ok(&["pqc", "keygen", "--alg", alg, "--out", &base]);
        let (pubk, key, sealed, out) = (format!("{base}.pub"), format!("{base}.key"), p("sealed.txt"), p("out.txt"));
        ok(&["pqc", "encrypt", "--key", &pubk, "--in", plain.to_str().unwrap(), "--out", &sealed, "--aad", "ctx"]);
        assert!(std::fs::read_to_string(&sealed).unwrap().starts_with(&format!("unicomm-pqc v1 sealed-box {alg}\n")));
        ok(&["pqc", "decrypt", "--key", &key, "--in", &sealed, "--out", &out, "--aad", "ctx"]);
        assert_eq!(std::fs::read(&out).unwrap(), b"post-quantum hello\n");
        assert!(!run(&["pqc", "decrypt", "--key", &key, "--in", &sealed, "--out", &out, "--aad", "wrong"]).status.success());
        assert!(!run(&["pqc", "encrypt", "--key", &key, "--in", plain.to_str().unwrap(), "--out", &sealed]).status.success(), "private key must not be accepted for encrypt");
        assert!(!run(&["pqc", "encrypt", "--key", &pubk, "--alg", "ml-dsa-87", "--in", plain.to_str().unwrap(), "--out", &sealed]).status.success());
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sign_verify_and_tamper() {
    let d = tmp("sig");
    let p = |s: &str| d.join(s).to_string_lossy().to_string();
    let msg = p("msg.txt");
    std::fs::write(&msg, b"release v1").unwrap();
    for alg in ["ml-dsa-87", "ml-dsa-65"] {
        let base = p(alg);
        ok(&["pqc", "keygen", "--alg", alg, "--out", &base]);
        let (pubk, key, sig) = (format!("{base}.pub"), format!("{base}.key"), p("msg.txt.sig"));
        ok(&["pqc", "sign", "--key", &key, "--in", &msg, "--out", &sig, "--alg", alg]);
        ok(&["pqc", "verify", "--key", &pubk, "--in", &msg, "--sig", &sig]);
        std::fs::write(&msg, b"release v2").unwrap();
        let bad = run(&["pqc", "verify", "--key", &pubk, "--in", &msg, "--sig", &sig]);
        assert_eq!(bad.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&bad.stderr).contains("INVALID"));
        std::fs::write(&msg, b"release v1").unwrap();
    }
    // refuses to overwrite a key without --force
    assert!(!run(&["pqc", "keygen", "--alg", "ml-dsa-87", "--out", &p("ml-dsa-87")]).status.success());
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(p("ml-dsa-87.key")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let _ = std::fs::remove_dir_all(&d);
}
