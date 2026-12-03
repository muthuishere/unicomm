//! Runs the whole matrix from the command line (server must run with --demo-insecure).
use unicomm_core::probe::{run, CASES};
#[tokio::main]
async fn main() {
    for (id, label, expect_ok) in CASES {
        let o = run(id).await;
        let pass = o.ok == *expect_ok;
        println!("{} {label:<50} [{}] {}ms {}", if pass { "PASS" } else { "FAIL" }, o.group, o.ms, o.detail);
    }
}
