FROM rust:1.85-slim AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin hawk \
    && mkdir -p /workspace \
    && chown hawk:hawk /workspace

COPY --from=builder /src/target/release/hawk /usr/local/bin/hawk

USER hawk
WORKDIR /workspace

ENTRYPOINT ["hawk"]
CMD ["check"]
