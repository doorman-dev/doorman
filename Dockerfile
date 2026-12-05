FROM rust:1.88-slim-bookworm AS rust-builder
# SAML (samael + xmlsec): bindgen needs libclang, and pkg-config finds xmlsec1.
RUN apt-get update \
    && apt-get install -y --no-install-recommends pkg-config libclang-dev libxmlsec1-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build/gateway-rs
COPY gateway-rs/Cargo.toml gateway-rs/Cargo.lock gateway-rs/rust-toolchain.toml ./
COPY gateway-rs/src ./src
COPY parity/openapi/python-openapi.json.gz.b64 /build/parity/openapi/python-openapi.json.gz.b64
RUN --mount=type=cache,id=doorman-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=doorman-cargo-target,target=/build/gateway-rs/target \
    cargo build --locked --release \
    && cp target/release/doorman-gateway /build/doorman-gateway

FROM node:22-bookworm-slim AS web-builder
WORKDIR /app/web-client
COPY web-client/package*.json ./
RUN npm ci --include=dev
COPY web-client/ .
ARG NEXT_PUBLIC_PROTECTED_USERS=
ARG NEXT_PUBLIC_GATEWAY_URL=
ENV NEXT_TELEMETRY_DISABLED=1
RUN NEXT_PUBLIC_PROTECTED_USERS="$NEXT_PUBLIC_PROTECTED_USERS" \
    NEXT_PUBLIC_GATEWAY_URL="$NEXT_PUBLIC_GATEWAY_URL" \
    npm run build \
    && npm prune --omit=dev

FROM node:22-bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl libprotobuf-dev protobuf-compiler libxmlsec1 libxmlsec1-openssl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=rust-builder /build/doorman-gateway /usr/local/bin/doorman-gateway
COPY --from=web-builder /app/web-client /app/web-client
COPY docker/entrypoint.sh /app/docker/entrypoint.sh
RUN chmod +x /app/docker/entrypoint.sh && mkdir -p /app/data /app/logs && groupadd --gid 10001 doorman && useradd --uid 10001 --gid doorman --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin doorman && chown -R doorman:doorman /app /usr/local/bin/doorman-gateway
USER doorman
EXPOSE 3001 3000
CMD ["/app/docker/entrypoint.sh"]
