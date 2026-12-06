//! Runs the whole matrix from the command line (server must run with --demo-insecure).
use unicomm_core::probe::{run, CASES};
#[tokio::main]
async fn main() {
    let mut failed = 0;
    for (id, label, expect_ok) in CASES {
        let o = run(id).await;
        let pass = o.ok == *expect_ok;
        if !pass {
            failed += 1;
        }
        println!("{} {label:<50} [{}] {}ms {}", if pass { "PASS" } else { "FAIL" }, o.group, o.ms, o.detail);
    }
    // A failing case must fail the gate (task check, CI); this used to exit 0 regardless.
    if failed > 0 {
        eprintln!("{failed} of {} matrix cases failed", CASES.len());
        std::process::exit(1);
    }
}
