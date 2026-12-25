# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS builder

ARG TARGETARCH

RUN apt-get update && apt-get install -y --no-install-recommends \
        python3-pip \
        ca-certificates \
    && pip3 install --no-cache-dir --break-system-packages cargo-zigbuild ziglang \
    && rm -rf /var/lib/apt/lists/*

RUN rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl

WORKDIR /src

# Pre-build dependencies for fast incremental rebuilds.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src ui \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && case "$TARGETARCH" in \
         amd64) TARGET="x86_64-unknown-linux-musl" ;; \
         arm64) TARGET="aarch64-unknown-linux-musl" ;; \
         *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && cargo zigbuild --release --target "$TARGET" \
    && rm -rf src ui

COPY src ./src
COPY ui ./ui

RUN touch src/main.rs src/lib.rs \
    && case "$TARGETARCH" in \
         amd64) TARGET="x86_64-unknown-linux-musl" ;; \
         arm64) TARGET="aarch64-unknown-linux-musl" ;; \
         *) echo "Unsupported TARGETARCH: $TARGETARCH" >&2; exit 1 ;; \
       esac \
    && cargo zigbuild --release --target "$TARGET" \
    && mkdir -p /out \
    && cp "target/${TARGET}/release/egress-guard" /out/egress-guard

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=builder /out/egress-guard /egress-guard

ENV PROXY_PORT=3128 \
    ADMIN_PORT=8087 \
    DB_PATH=/data/egress-guard.db

EXPOSE 3128 8087

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/egress-guard", "healthcheck"]

ENTRYPOINT ["/egress-guard"]
