# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:24.15-alpine AS web-builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

COPY . .
RUN npm run build:selfhosted

FROM rust:1.95-alpine AS rust-builder
WORKDIR /app

RUN apk add --no-cache musl-dev

COPY src/server/db/migrations ./src/server/db/migrations
COPY server ./server

RUN cargo build --release --locked --manifest-path server/Cargo.toml

FROM alpine:3.21 AS runtime
WORKDIR /app

RUN apk add --no-cache ca-certificates \
  && addgroup -g 1000 -S kagelin \
  && adduser -u 1000 -S kagelin -G kagelin \
  && mkdir -p /data \
  && chown -R kagelin:kagelin /data

COPY --from=web-builder /app/out ./out
COPY --from=rust-builder /app/server/target/release/kagelin-server ./kagelin-server

ENV PORT=3000
ENV DATA_DIR=/data
ENV TMPDIR=/tmp
ENV KAGELIN_STATIC_DIR=/app/out

USER kagelin
VOLUME ["/data"]
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/app/kagelin-server", "--healthcheck"]

CMD ["/app/kagelin-server"]
