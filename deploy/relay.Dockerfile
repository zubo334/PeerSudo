# peersudo-relay for Linux. Build context: the repository root (see .dockerignore).
FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p peersudo-relay

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /data && chown 65532:65532 /data
COPY --from=build /src/target/release/peersudo-relay /usr/local/bin/
USER 65532:65532
VOLUME /data
ENTRYPOINT ["peersudo-relay"]
CMD ["--listen", "127.0.0.1:8080", "--db", "/data/relay.sqlite"]
