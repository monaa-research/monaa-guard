# syntax=docker/dockerfile:1

FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates

RUN cargo build --release --locked --bin monaa-guard --bin monaa-guard-http \
    && strip /src/target/release/monaa-guard /src/target/release/monaa-guard-http

FROM alpine:3.21

LABEL org.opencontainers.image.source="https://github.com/monaa-research/monaa-guard"
LABEL org.opencontainers.image.description="Pure-Rust 80.1%/5.02x AI input token compactor & 10us fail-closed MCP wire firewall (v0.3.3)"
LABEL org.opencontainers.image.licenses="Apache-2.0"

RUN apk add --no-cache ca-certificates \
    && adduser -D -u 10001 monaa

COPY --from=builder /src/target/release/monaa-guard /usr/local/bin/monaa-guard
COPY --from=builder /src/target/release/monaa-guard-http /usr/local/bin/monaa-guard-http

USER monaa
ENTRYPOINT ["monaa-guard"]
CMD ["mcp"]
