FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS build
WORKDIR /build
RUN apt-get update && apt-get install -y --no-install-recommends cmake nasm clang pkg-config \
    && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates/ crates/
COPY specs/ specs/
RUN cargo build --locked --release -p azcipher-server --bin azcipher \
    && install -d -m 0700 /data/.azcipher

FROM scratch AS linux-binary
COPY --from=build /build/target/release/azcipher /azcipher

FROM mcr.microsoft.com/azurelinux/distroless/base:3.0@sha256:84b96d08965f8a5ecd638076e9dc2e3e11ba306b980a6ab8882dd8110b08170a AS runtime
COPY LICENSE-MIT LICENSE-APACHE /licenses/
WORKDIR /data
USER 65532:65532
EXPOSE 10020 10021
ENTRYPOINT ["/usr/local/bin/azcipher"]
# The admin listener stays on the container's loopback address (azuniverse ADR-0018), where
# `azcipher status --ready` inside the container reaches /readyz; publish it with
# --admin-bind same and an admin token file (azuniverse ADR-0031).
CMD ["serve", "--bind", "0.0.0.0", "--port", "10020", "--admin-port", "10021", "--in-memory", "--tls-generate"]

FROM runtime AS prebuilt
ARG TARGETARCH
COPY --chmod=0755 prebuilt/linux/${TARGETARCH}/azcipher /usr/local/bin/azcipher
COPY --chown=65532:65532 prebuilt/data /data

FROM runtime AS source
COPY --from=linux-binary /azcipher /usr/local/bin/azcipher
COPY --from=build --chown=65532:65532 /data /data