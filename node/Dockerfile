# Drema community node (docs/community-nodes.md). A static binary on an empty image.
#
#   docker build -t drema-node:dev .                                  # this machine's platform
#   docker buildx build --platform linux/amd64,linux/arm64 -t <image>:<tag> --push .
#
# The build runs on the builder's own platform and cross-compiles with zig for the target, so
# both images are built at native speed without emulation.

FROM --platform=$BUILDPLATFORM rust:1.98-alpine3.22 AS build
RUN apk add --no-cache musl-dev zig libcap-setcap
RUN cargo install --locked cargo-zigbuild@0.24.1
ARG TARGETARCH
RUN case "$TARGETARCH" in \
        amd64) echo x86_64-unknown-linux-musl ;; \
        arm64) echo aarch64-unknown-linux-musl ;; \
        *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac > /target && rustup target add "$(cat /target)"
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,id=drema-node-target-$TARGETARCH \
    cargo zigbuild --release --locked --target "$(cat /target)" --bin drema-node \
    && cp "target/$(cat /target)/release/drema-node" /drema-node
# Port 443 without root: the binary carries the one capability it needs, and the container runs
# with every other one dropped (--cap-drop ALL --cap-add NET_BIND_SERVICE).
RUN setcap cap_net_bind_service=+ep /drema-node && /drema-node version || true
# The state volume (the chosen port): an empty directory the node's user owns, which a named volume
# mounted there takes its owner from.
RUN mkdir -p /state && chown 65532:65532 /state

FROM scratch
COPY --from=build /drema-node /drema-node
COPY --from=build --chown=65532:65532 /state /var/lib/drema-node
USER 65532:65532
EXPOSE 443/tcp 8443/tcp 2053/tcp 2083/tcp 2087/tcp 2096/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 CMD ["/drema-node", "health"]
ENTRYPOINT ["/drema-node"]
CMD ["run"]
