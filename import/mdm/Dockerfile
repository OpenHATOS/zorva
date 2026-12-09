# syntax=docker/dockerfile:1

FROM lukemathwalker/cargo-chef:latest-rust-1-bookworm AS chef
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --locked --package mdm-api --recipe-path recipe.json
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --package mdm-api --bin mdm-api

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
WORKDIR /app
COPY --from=builder /app/target/release/mdm-api /usr/local/bin/mdm-api

ENV MDM_API_BIND=0.0.0.0:8080
ENV RUST_LOG=info
EXPOSE 8080

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/mdm-api"]
