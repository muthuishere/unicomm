# UniComm public demo site (unicomm server --public). Build context: mvp/
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --bin unicomm

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/unicomm /usr/local/bin/
WORKDIR /var/lib/unicomm
ENTRYPOINT ["unicomm", "server"]
