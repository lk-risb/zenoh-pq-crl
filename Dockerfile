# zenohd 1.10.2 with post-quantum key exchange, certificate revocation lists and fixes for the router. README.md says what each patch does.
# The source is the archive of the upstream tag, pinned by SHA-256 (its tree is the one of commit cc839802639e3b7ebea50990f7a819fe8990b0fe), plus
# patches/. The toolchain is the one of the tag (rust-toolchain.toml: 1.97.1). Cargo runs one job per CPU and needs about 4 GB of memory.
# The storage_manager plugin is built in the same cargo run: a plugin loads only when its rustc, zenoh version and features match those of zenohd.
# It is in /usr/lib. Plugins stay off until a configuration loads them.
# The program runs as uid 10001: key files must be readable by it.
FROM rust:1.97.1-slim-trixie@sha256:8e8cf8f7fd54a2d23d5a743b3a03f56e26b6c774276c33fa0595111704ebb15c AS build
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git && rm -rf /var/lib/apt/lists/*
ARG ZENOH_TAG=1.10.2
ARG ZENOH_SHA256=45515fb64f6aaa0080521d2ea31362f13fc81302ce4f490659c5c3af84e45bd5
RUN curl -fsSL --proto '=https' -o /tmp/zenoh.tar.gz "https://github.com/eclipse-zenoh/zenoh/archive/refs/tags/${ZENOH_TAG}.tar.gz" \
 && echo "${ZENOH_SHA256}  /tmp/zenoh.tar.gz" | sha256sum -c - \
 && mkdir /src && tar -xzf /tmp/zenoh.tar.gz -C /src --strip-components=1
COPY patches/ /patches/
# "|| exit 1": without it a patch that no longer applies is skipped and the image builds without it
RUN cd /src && for p in /patches/*.patch; do git apply "$p" || exit 1; done \
 && cargo build --release --locked -p zenohd -p zenoh-plugin-storage-manager && ./target/release/zenohd --version \
 && test -f target/release/libzenoh_plugin_storage_manager.so
# The lock file patch brings rustls 0.23.47 and rustls-webpki 0.103.17 (RUSTSEC-2026-0349 and -0382). From 0.23.46 on, a zenoh that reads and writes
# one TLS connection at the same time crashes on ordinary traffic (upstream #2910): the split stream of upstream-2910 must be there.
RUN grep -q 'WriteHalf<TlsStream' /src/io/zenoh-links/zenoh-link-tls/src/unicast.rs

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 --no-create-home zenoh
COPY --from=build /src/target/release/zenohd /usr/local/bin/zenohd
COPY --from=build /src/target/release/libzenoh_plugin_storage_manager.so /usr/lib/
COPY LICENSE NOTICE.md /usr/share/doc/zenoh/
LABEL org.opencontainers.image.source="https://github.com/lk-risb/zenoh-pq-crl" \
      org.opencontainers.image.description="Unofficial zenohd 1.10.2 with post-quantum key exchange and certificate revocation lists" \
      org.opencontainers.image.licenses="EPL-2.0 OR Apache-2.0"
USER 10001
ENTRYPOINT ["/usr/local/bin/zenohd"]
