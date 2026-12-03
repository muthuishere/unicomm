//! UniComm PQ MVP server binary. See server.rs.
//!   default:          https+wss :8443 (PQ preferred) and h3 udp/8443 (PQ required)
//!   --demo-insecure:  also http+ws :8088 (plaintext) and https+wss / h3 :8444 (classical only)
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    unicomm_core::server::run(std::env::args().collect()).await
}
