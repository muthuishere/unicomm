//! gRPC client for UniComm (no tonic): HTTP/2 over the crate's post-quantum TLS policies.
//!
//! * [Client] / [CallOptions]: a multiplexed h2 connection with unary, server-streaming, client-streaming and
//!   bidi calls on raw protobuf bytes ([Client::call], [Client::unary]); every connection reports its negotiated
//!   key exchange ([Client::conn_info]).
//! * [schema]: descriptor sources (FileDescriptorSet, protoc, server reflection v1/v1alpha) and a .proto printer,
//!   used with prost-reflect `DynamicMessage` for JSON <-> protobuf.
//! * [cli]: the `unicomm grpc` command (`call`, `list`, `describe`, `health`); see [cli::HELP] and docs/guides/grpc.md.
//!
//! ```ignore
//! let opts = unicomm_core::grpc::CallOptions { policy: unicomm_core::Policy::PqRequired, ..Default::default() };
//! let client = unicomm_core::grpc::Client::connect("localhost:8443", &opts).await?;
//! assert!(client.conn_info().post_quantum);
//! let reply = client.unary("/pkg.Echo/Say", &request_bytes, &opts).await?;
//! ```
pub mod cli;
pub mod client;
pub mod frame;
pub mod schema;

pub use client::{Call, CallOptions, CallReceiver, CallSender, Client, ConnInfo, PolicyRefused};
pub use frame::{Code, Status, DEFAULT_MAX_MESSAGE};

/// Entry point for `unicomm grpc ...`: runs the command and exits the process with its code when non-zero.
pub async fn run(args: Vec<String>) -> anyhow::Result<()> {
    if args.first().map(String::as_str) == Some("serve") {
        return crate::grpc_server::run(args[1..].to_vec()).await;
    }
    let code = cli::main_with(args).await;
    if code != 0 { std::process::exit(code); }
    Ok(())
}
