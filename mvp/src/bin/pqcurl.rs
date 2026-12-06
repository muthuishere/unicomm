//! pqcurl: compatibility shim. The client lives in `unicomm curl` (src/curl.rs); this binary is not shipped.
#[tokio::main]
async fn main() { unicomm_core::curl::main_with(std::env::args().skip(1).collect()).await }
