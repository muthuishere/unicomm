# Builds the binaries once, then tests trust + PQ TLS on Debian (trixie) and Fedora.
FROM rust:1-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY skills ./skills
RUN cargo build --release --bin unicomm --bin pqcurl --bin pq-mvp

FROM debian:trixie AS debian
RUN apt-get update -qq && apt-get install -y -qq ca-certificates curl openssl libnss3-tools >/dev/null
COPY --from=build /src/target/release/unicomm /src/target/release/pqcurl /src/target/release/pq-mvp /usr/local/bin/
COPY test/linux/run.sh /run.sh
CMD ["sh", "/run.sh"]

FROM fedora:latest AS fedora
RUN dnf -y -q install ca-certificates curl openssl nss-tools procps-ng >/dev/null
COPY --from=build /src/target/release/unicomm /src/target/release/pqcurl /src/target/release/pq-mvp /usr/local/bin/
COPY test/linux/run.sh /run.sh
CMD ["sh", "/run.sh"]
