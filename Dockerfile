# syntax=docker/dockerfile:1
# Literal FROM lines (not ARGs) so Renovate can keep the digests current.

# Build: a musl toolchain on each target architecture, so the binary is static and no cross compiler is needed.
# rust-toolchain.toml is deliberately not copied: the image's own 1.97.0 is the pinned toolchain, and rustup
# would otherwise try to download clippy and rustfmt.
FROM rust:1.100.1-alpine3.23@sha256:3157e5819a3f58357087727fe303b55d8a135258d965fc99ad6060f33dd870c3 AS build
RUN apk add --no-cache build-base cmake perl
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# The musl target links statically by default; a global +crt-static would also apply to proc-macros and fail.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p asn-blocker \
 && install -D target/release/asn-blocker /out/usr/local/bin/asn-blocker
# The volume's mount point, owned by the runtime user: a new named volume inherits this owner
RUN install -d -o 10001 -g 10001 -m 0700 /out/data

# Run: no shell, no package manager, no libc, no OpenSSL; the only files are the binary and /data.
# The CA certificates are compiled into the binary (webpki-root-certs), so none are needed here.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/usr/local/bin/asn-blocker /usr/local/bin/asn-blocker
COPY --from=build --chown=10001:10001 /out/data /data
ENV DATA_DIR=/data
USER 10001:10001
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["/usr/local/bin/asn-blocker", "healthcheck"]
# One process: the scheduler runs inside the server. SIGTERM stops it cleanly (at most 5 s).
ENTRYPOINT ["/usr/local/bin/asn-blocker"]
CMD ["serve"]
