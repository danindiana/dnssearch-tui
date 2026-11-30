FROM rust:1.88-alpine AS build-stage

RUN apk add --no-cache musl-dev
WORKDIR /app

COPY Cargo.toml ./
COPY src ./src

RUN cargo build --release

FROM alpine:latest

WORKDIR /app
COPY --from=build-stage /app/target/release/dnssearch /app/dnssearch
COPY names.txt /app/names.txt

ENTRYPOINT ["/app/dnssearch"]
