FROM rust:1.85-slim AS builder
WORKDIR /src
COPY . .
RUN cargo build --release

# Intentional catches: unpinned :latest base image and chmod -R 777
FROM alpine:latest
COPY --from=builder /src/target/release/app /usr/local/bin/app
RUN chmod -R 777 /srv/app
USER app
ENTRYPOINT ["/usr/local/bin/app"]
