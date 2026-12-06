//! unicomm-relay: compatibility shim. The relay lives in `unicomm relay` (src/relay_cli.rs); this binary is not shipped.
#[tokio::main]
async fn main() -> anyhow::Result<()> { unicomm_core::relay_cli::run(std::env::args().collect()).await }
