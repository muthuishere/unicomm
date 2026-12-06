//! Known-answer tests for the pqc module, using NIST ACVP vectors (tests/data/pqc_kat.json, copied unmodified).
//!   ML-KEM-768 / 1024: decapsulation (FIPS 203): dk + ciphertext must give exactly the expected shared secret.
//!   ML-DSA-65 / 87: external pure verification (FIPS 204, empty context): expected signatures verify; the ACVP
//!   "must fail" signatures are rejected.
//! aws-lc-rs has no deterministic key generation or fixed-randomness encapsulation for ML-KEM, so keygen and
//! encapsulation are covered by round-trip and size tests (see the unit tests in src/pqc.rs), not by KATs.
use serde_json::Value;
use unicomm_core::pqc::{dsa_verify, kem_decapsulate, KemAlg, SigAlg};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
}
fn data() -> Value { serde_json::from_str(include_str!("data/pqc_kat.json")).unwrap() }

#[test]
fn acvp_ml_kem_decapsulation() {
    let d = data();
    let tests = d["kem"].as_array().unwrap();
    assert_eq!(tests.len(), 2);
    for t in tests {
        let alg = KemAlg::parse(t["alg"].as_str().unwrap()).unwrap();
        let ss = kem_decapsulate(alg, &hex(t["dk"].as_str().unwrap()), &hex(t["c"].as_str().unwrap())).unwrap();
        assert_eq!(&ss[..], &hex(t["k"].as_str().unwrap())[..], "{} tcId {}", alg.name(), t["tcId"]);
    }
}

#[test]
fn acvp_ml_dsa_verify() {
    let d = data();
    let tests = d["dsa"].as_array().unwrap();
    assert_eq!(tests.len(), 4);
    let (mut pos, mut neg) = (0, 0);
    for t in tests {
        let alg = SigAlg::parse(t["alg"].as_str().unwrap()).unwrap();
        let ok = dsa_verify(alg, &hex(t["pk"].as_str().unwrap()), &hex(t["message"].as_str().unwrap()), &hex(t["signature"].as_str().unwrap())).unwrap();
        assert_eq!(ok, t["valid"].as_bool().unwrap(), "{} tcId {} ({})", alg.name(), t["tcId"], t["reason"]);
        if ok { pos += 1 } else { neg += 1 }
    }
    assert_eq!((pos, neg), (2, 2));
}
