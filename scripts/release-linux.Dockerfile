# Linux release build, one platform per run (docker buildx build --platform linux/amd64|linux/arm64).
# Context: the repo root. Driven by scripts/release-linux.sh; run that, not this file.
# glibc baseline: Debian 12 (bookworm, glibc 2.36). The smoke test runs the result on Ubuntu 22.04 (glibc 2.35) too.
ARG RUST_IMAGE=rust:1-bookworm
ARG MUSL_IMAGE=rust:1-alpine

FROM ${RUST_IMAGE} AS build
WORKDIR /src/mvp
COPY mvp/Cargo.toml mvp/Cargo.lock ./
COPY mvp/src src
COPY mvp/skills skills
RUN cargo build --release --locked

FROM build AS pkg
ARG VERSION
ARG ARCHNAME
COPY LICENSE README.md /src/
COPY scripts/BINDINGS.txt /src/BINDINGS.txt
COPY mvp/include/unicomm.h /src/mvp/include/unicomm.h
RUN set -eux; d=/out/unicomm-v${VERSION}-linux-${ARCHNAME}; mkdir -p "$d/include"; \
    for b in pq-mvp pqcurl unicomm unicomm-relay; do install -m 0755 target/release/$b "$d/$b"; done; \
    install -m 0755 target/release/libunicomm_core.so "$d/libunicomm_core.so"; \
    strip --strip-unneeded "$d/pq-mvp" "$d/pqcurl" "$d/unicomm" "$d/unicomm-relay" "$d/libunicomm_core.so"; \
    install -m 0644 /src/mvp/include/unicomm.h "$d/include/unicomm.h"; \
    install -m 0644 /src/LICENSE /src/README.md /src/BINDINGS.txt "$d/"; \
    cd /out && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - "unicomm-v${VERSION}-linux-${ARCHNAME}" | gzip -9n > "unicomm-v${VERSION}-linux-${ARCHNAME}.tar.gz"

# Output stage: just the archive.
FROM scratch AS dist
COPY --from=pkg /out/*.tar.gz /

# Optional: fully static pqcurl (musl), runs on any Linux of the same CPU.
FROM ${MUSL_IMAGE} AS musl
RUN apk add --no-cache build-base cmake perl
WORKDIR /src/mvp
COPY mvp/Cargo.toml mvp/Cargo.lock ./
COPY mvp/src src
COPY mvp/skills skills
# explicit --target keeps proc-macros (host) out of the crt-static flags
RUN T=$(rustc -vV | sed -n 's/^host: //p') && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --bin pqcurl --target $T \
 && strip --strip-unneeded target/$T/release/pqcurl && cp target/$T/release/pqcurl /pqcurl-static

FROM scratch AS static
COPY --from=musl /pqcurl-static /pqcurl-static
