# UniComm public demo site (pq-mvp --public). Build context: mvp/
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --bin pq-mvp --bin pqcurl

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/pq-mvp /src/target/release/pqcurl /usr/local/bin/
WORKDIR /var/lib/unicomm
ENTRYPOINT ["pq-mvp"]
