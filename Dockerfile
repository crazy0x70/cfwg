ARG RUST_IMAGE=rust:1-alpine3.24
ARG ALPINE_IMAGE=alpine:3.24

FROM ${RUST_IMAGE} AS builder

RUN apk add --no-cache musl-dev cmake make clang

WORKDIR /src

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src

RUN set -eu; \
    target="$(rustc -vV | awk '/^host:/ {print $2}')"; \
    RUSTFLAGS="-C target-feature=+crt-static" \
      cargo build --release --locked --target "${target}" --bin warp-socksd; \
    mkdir -p /out; \
    cp "target/${target}/release/warp-socksd" /out/warp-socksd; \
    if readelf -l /out/warp-socksd | grep -q 'INTERP'; then \
      echo "expected static musl binary, found dynamic interpreter:" >&2; \
      ldd /out/warp-socksd >&2 || true; \
      exit 1; \
    fi

FROM ${ALPINE_IMAGE} AS runtime-deps

RUN apk add --no-cache \
    ca-certificates \
    iproute2-minimal \
    wireguard-tools-wg

RUN mkdir -p /rootfs/app /rootfs/etc/ssl/certs /rootfs/etc /rootfs/sbin /rootfs/usr/bin /rootfs/usr/share /rootfs/lib /rootfs/usr/lib \
    && mkdir -m 1777 -p /rootfs/tmp \
    && cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/ca-certificates.crt \
    && cp -r /usr/share/iproute2 /rootfs/usr/share/iproute2 \
    && for bin in /sbin/ip /usr/bin/wg; do \
        mkdir -p "/rootfs$(dirname "$bin")"; \
        cp "$bin" "/rootfs$bin"; \
        ldd "$bin" | awk '/=>/ {print $3} /^\// {print $1}' | sort -u | while read -r lib; do \
          [ -n "$lib" ] || continue; \
          mkdir -p "/rootfs$(dirname "$lib")"; \
          cp "$lib" "/rootfs$lib"; \
        done; \
      done

FROM scratch

COPY --from=runtime-deps /rootfs/ /
COPY --from=builder /out/warp-socksd /app/warp-socksd

ENV PATH=/usr/bin:/sbin:/app \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    TMPDIR=/tmp \
    WARP_BACKEND=legacy

WORKDIR /app

EXPOSE 1080/tcp
EXPOSE 1080/udp

ENTRYPOINT ["/app/warp-socksd"]
