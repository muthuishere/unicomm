//! Readiness score and level: formula, skipped rows, level rules, gating, badge. Pure (no network).
use std::time::Duration;
use unicomm_core::check::{badge_svg, gate, parse_ssh_target, BadgeCache, BadgeVal, Check, Report, Status};

fn row(id: &str, s: Status) -> Check { Check { id: id.into(), label: id.into(), status: s, detail: String::new(), fix: String::new() } }
fn rep(rows: &[(&str, Status)]) -> Report { Report { target: "t".into(), checks: rows.iter().map(|(i, s)| row(i, *s)).collect(), post_quantum: false, chain: vec![], protocols: Some(serde_json::json!({})) } }
use Status::*;
const FULL: &[(&str, Status)] = &[("reachable", Pass), ("tls-version", Pass), ("kx-hybrid", Pass), ("kx-pq-required", Pass), ("classical-downgrade", Pass),
    ("cert-key", Pass), ("cert-expiry", Pass), ("cert-trust", Pass), ("hsts", Pass)];
fn with(over: &[(&str, Status)]) -> Report { let mut v: Vec<(&str, Status)> = FULL.to_vec(); for (i, s) in over { v.iter_mut().find(|(k, _)| k == i).unwrap().1 = *s; } rep(&v) }

#[test]
fn all_pass_is_100_level_4() {
    let r = rep(FULL).readiness().unwrap();
    assert_eq!((r.score, r.level), (Some(100), 4));
}
#[test]
fn formula_is_weight_times_credit_over_weights_of_scored_rows() {
    // kx-hybrid(30) fail, warn on classical-downgrade(10 -> 5 points): earned = 90-30-10+5 = 55 of 90 -> round(61.1) = 61
    let r = with(&[("kx-hybrid", Fail), ("classical-downgrade", Warn)]).readiness().unwrap();
    assert_eq!((r.possible, r.earned_half, r.score), (90, 110, Some(61)));
    let j = with(&[("kx-hybrid", Fail)]).json();
    assert_eq!(j["readiness"]["breakdown"]["possible"], 90); assert!(j["readiness"]["breakdown"]["formula"].as_str().unwrap().contains("not a fail"));
    assert_eq!(j["readiness"]["breakdown"]["rows"].as_array().unwrap().len(), 9);
}
#[test]
fn skipped_and_info_rows_leave_the_denominator() {
    let a = with(&[("hsts", Skip), ("cert-expiry", Info)]).readiness().unwrap();
    assert_eq!((a.possible, a.score), (80, Some(100)), "unknown is not a fail");
    assert_eq!(a.excluded.len(), 2);
    let b = with(&[("hsts", Fail)]).readiness().unwrap();
    assert!(b.score.unwrap() < 100);
}
#[test]
fn nothing_scoreable_means_no_score_never_a_number() {
    let r = rep(&[("reachable", Skip), ("hsts", Skip)]).readiness().unwrap();
    assert_eq!((r.score, r.level), (None, 0));
    assert!(rep(&[("files-scanned", Info), ("cbom-inventory", Pass)]).readiness().is_none(), "folder reports carry no score");
    assert!(rep(&[("files-scanned", Info)]).json().get("readiness").is_none());
}
#[test]
fn level_rules() {
    assert_eq!(with(&[("tls-version", Warn)]).readiness().unwrap().level, 0);
    assert_eq!(with(&[("reachable", Fail), ("tls-version", Skip), ("kx-hybrid", Skip)]).readiness().unwrap().level, 0);
    assert_eq!(with(&[("kx-hybrid", Fail)]).readiness().unwrap().level, 1);
    assert_eq!(with(&[("kx-pq-required", Fail)]).readiness().unwrap().level, 2);
    assert_eq!(with(&[("kx-pq-required", Skip)]).readiness().unwrap().level, 2, "unknown cannot earn level 3");
    // hybrid server that accepts classical clients: level 3 is the sensible target, 4 needs enforcement
    assert_eq!(with(&[("classical-downgrade", Warn)]).readiness().unwrap().level, 3);
    assert_eq!(with(&[("hsts", Warn)]).readiness().unwrap().level, 3);
    assert_eq!(with(&[("cert-key", Info)]).readiness().unwrap().level, 3);
    // a PQ-broken side path (the forgotten API / admin listener) holds the level at 2
    let mut v = FULL.to_vec(); v.push(("grpc-kx", Warn));
    assert_eq!(rep(&v).readiness().unwrap().level, 2);
    let mut v = FULL.to_vec(); v.push(("wss", Fail));
    assert_eq!(rep(&v).readiness().unwrap().level, 2);
}
#[test]
fn level_and_name_in_json() {
    let j = rep(FULL).json();
    assert_eq!(j["readiness"]["level"], 4); assert!(j["readiness"]["level_name"].as_str().unwrap().contains("enforced")); assert_eq!(j["readiness"]["score"], 100);
    assert!(rep(FULL).table(unicomm_core::Policy::Hybrid).contains("level 4 of 4"));
}
#[test]
fn gate_exit_codes() {
    let r = with(&[("classical-downgrade", Warn)]); // score 94, level 3
    assert_eq!(r.readiness().unwrap().score, Some(94)); // 85 of 90 points
    assert_eq!(gate(&r, None, None).0, 0);
    assert_eq!(gate(&r, Some(90), Some(3)).0, 0);
    assert_eq!(gate(&r, Some(99), None).0, 4);
    assert_eq!(gate(&r, None, Some(4)).0, 4);
    let failing = with(&[("kx-hybrid", Fail)]);
    assert_eq!(gate(&failing, None, None).0, 4, "a FAIL row still exits 4");
    let folder = rep(&[("files-scanned", Info)]);
    assert_eq!(gate(&folder, None, None).0, 0);
    assert_eq!(gate(&folder, Some(1), None).0, 4, "no score cannot meet a minimum");
}
#[test]
fn badge_svg_and_shields_json() {
    let b = BadgeVal { level: 3, score: Some(94) };
    let svg = b.svg();
    assert!(svg.starts_with("<svg") && svg.contains("post-quantum") && svg.contains("level 3 \u{b7} score 94") && svg.ends_with("</svg>"));
    let j = b.shields_json();
    assert_eq!(j["schemaVersion"], 1); assert_eq!(j["label"], "post-quantum"); assert_eq!(j["message"], "level 3 \u{b7} score 94");
    assert_eq!(BadgeVal { level: 0, score: None }.message(), "level 0");
    assert!(badge_svg("a", "b", "#000").contains("width="));
}
#[test]
fn badge_cache_is_bounded_and_expires() {
    let c = BadgeCache::new(Duration::from_millis(80), 3);
    for i in 0..10 { c.put(format!("h{i}"), BadgeVal { level: 1, score: Some(i) }); }
    assert!(c.len() <= 3);
    assert!(c.get("h9").is_some()); assert!(c.get("h0").is_none());
    std::thread::sleep(Duration::from_millis(120));
    assert!(c.get("h9").is_none(), "expired after the ttl");
}
#[test]
fn ssh_target_parsing() {
    assert_eq!(parse_ssh_target("ssh://Example.com").unwrap().port, 22);
    assert_eq!(parse_ssh_target("ssh://example.com:2222").unwrap().port, 2222);
    assert_eq!(parse_ssh_target("ssh://[2001:db8::1]:22").unwrap().host, "2001:db8::1");
    assert!(parse_ssh_target("ssh://user@host").is_err());
    assert!(parse_ssh_target("https://host").is_err());
}
