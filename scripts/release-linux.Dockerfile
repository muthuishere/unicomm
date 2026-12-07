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
COPY mvp/schema schema
RUN cargo build --release --locked

FROM build AS pkg
ARG VERSION
ARG ARCHNAME
COPY LICENSE README.md /src/
COPY scripts/BINDINGS.txt /src/BINDINGS.txt
COPY mvp/include/unicomm.h /src/mvp/include/unicomm.h
COPY mvp/install/install.sh mvp/install/install.cmd /src/
RUN set -eux; d=/out/unicomm-v${VERSION}-linux-${ARCHNAME}; mkdir -p "$d/include"; \
    install -m 0755 target/release/unicomm "$d/unicomm"; \
    install -m 0755 target/release/libunicomm_core.so "$d/libunicomm_core.so"; \
    strip --strip-unneeded "$d/unicomm" "$d/libunicomm_core.so"; \
    install -m 0755 /src/install.sh "$d/install.sh"; install -m 0644 /src/install.cmd "$d/"; \
    install -m 0644 /src/mvp/include/unicomm.h "$d/include/unicomm.h"; \
    install -m 0644 /src/LICENSE /src/README.md /src/BINDINGS.txt "$d/"; \
    cd /out && tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - "unicomm-v${VERSION}-linux-${ARCHNAME}" | gzip -9n > "unicomm-v${VERSION}-linux-${ARCHNAME}.tar.gz"

# Output stage: just the archive.
FROM scratch AS dist
COPY --from=pkg /out/*.tar.gz /

# Optional: fully static unicomm (musl), runs on any Linux of the same CPU.
FROM ${MUSL_IMAGE} AS musl
RUN apk add --no-cache build-base cmake perl
WORKDIR /src/mvp
COPY mvp/Cargo.toml mvp/Cargo.lock ./
COPY mvp/src src
COPY mvp/skills skills
COPY mvp/schema schema
# explicit --target keeps proc-macros (host) out of the crt-static flags
RUN T=$(rustc -vV | sed -n 's/^host: //p') && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --bin unicomm --target $T \
 && strip --strip-unneeded target/$T/release/unicomm && cp target/$T/release/unicomm /unicomm-static

FROM scratch AS static
COPY --from=musl /unicomm-static /unicomm-static
