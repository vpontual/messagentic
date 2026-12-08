# syntax=docker/dockerfile:1
# Pinned by digest (update deliberately): rust:1-bookworm
FROM rust:1-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS build
WORKDIR /src
COPY node/Cargo.toml node/Cargo.lock ./
# Cache dependencies separately from the source.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
 && cargo build --release --locked && rm -rf src
COPY node/src ./src
COPY node/ui ./ui
RUN touch src/main.rs src/lib.rs && cargo build --release --locked

# debian:bookworm-slim
FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home /data messagentic \
 && mkdir /data && chown messagentic /data
COPY --from=build /src/target/release/messagentic /usr/local/bin/messagentic
USER messagentic
ENV MESSAGENTIC_DATA=/data \
    MESSAGENTIC_IN_CONTAINER=1 \
    MESSAGENTIC_PUBLIC_LISTEN=0.0.0.0:8080 \
    MESSAGENTIC_PRIVATE_LISTEN=0.0.0.0:8081
VOLUME /data
EXPOSE 8080 8081
HEALTHCHECK --interval=30s --timeout=8s --start-period=40s --retries=3 CMD ["messagentic", "healthcheck"]
ENTRYPOINT ["messagentic"]
CMD ["serve"]
