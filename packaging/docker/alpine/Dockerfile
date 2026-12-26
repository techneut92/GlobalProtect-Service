# syntax=docker/dockerfile:1

ARG ALPINE_VERSION=3.25

# The rustup in it installs the toolchain of rust-toolchain.toml.
FROM rust:alpine${ALPINE_VERSION} AS builder

WORKDIR /src

RUN apk add --no-cache \
    build-base \
    make \
    openssl-dev \
    pkgconf

COPY . .

RUN RUSTFLAGS="-C target-feature=-crt-static" \
    make build

RUN install -Dm755 target/release/gpclient /out/usr/bin/gpclient \
    && install -Dm755 target/release/gpauth /out/usr/bin/gpauth \
    && install -Dm755 packaging/files/usr/libexec/gpclient/vpnc-script /out/usr/libexec/gpclient/vpnc-script \
    && install -Dm755 packaging/files/usr/libexec/gpclient/hipreport.sh /out/usr/libexec/gpclient/hipreport.sh

FROM alpine:${ALPINE_VERSION}

ENV SUDO_UID=1000 \
    HOME=/root

RUN apk add --no-cache \
    ca-certificates \
    iproute2 \
    iputils \
    libgcc \
    openssl \
    && addgroup -g 1000 gp \
    && adduser -D -u 1000 -G gp gp \
    && update-ca-certificates

COPY --from=builder /out/ /

ENTRYPOINT ["gpclient"]
CMD ["--help"]
