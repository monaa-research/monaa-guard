# syntax=docker/dockerfile:1

FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates

RUN cargo build --release --locked --bin monaa-guard \
    && strip /src/target/release/monaa-guard

FROM alpine:3.21

RUN apk add --no-cache ca-certificates \
    && adduser -D -u 10001 monaa

COPY --from=builder /src/target/release/monaa-guard /usr/local/bin/monaa-guard

USER monaa
ENTRYPOINT ["monaa-guard"]
CMD ["mcp"]
