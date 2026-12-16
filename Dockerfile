# Multi-stage production Dockerfile for LiberateHW Studio + Virtual Hardware Twin (.hwtwin)
FROM node:22-slim AS ui-builder
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1.88-slim-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml ./
COPY crates/ ./crates/
COPY --from=ui-builder /src/ui/dist ./ui/dist
RUN cargo build --release -p liberatehw-cli

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 10001 liberatehw
WORKDIR /app
COPY --from=rust-builder /src/target/release/liberatehw /usr/local/bin/liberatehw
COPY registry/ /app/registry/
USER liberatehw
EXPOSE 7878 3240 55443/udp 55443/tcp
ENTRYPOINT ["liberatehw"]
CMD ["ui", "--host", "0.0.0.0", "--port", "7878", "--registry", "/app/registry"]
