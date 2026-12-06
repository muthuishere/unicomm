FROM rust:1-bookworm
WORKDIR /src/mvp
COPY mvp/Cargo.toml mvp/Cargo.lock ./
COPY mvp/src src
COPY mvp/skills skills
COPY mvp/install install
RUN cargo build --release --locked --bin unicomm && install -m 0755 target/release/unicomm /usr/local/bin/unicomm
