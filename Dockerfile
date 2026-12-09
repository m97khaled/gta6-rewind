FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    make \
    file \
    clang-18 \
    lld-18 \
    llvm-18 \
    pkg-config \
    && rm -rf /var/lib/apt/lists/* \
    && ln -sf /usr/bin/clang-18 /usr/bin/clang \
    && ln -sf /usr/bin/clang++-18 /usr/bin/clang++ \
    && ln -sf /usr/bin/lld-18 /usr/bin/lld \
    && ln -sf /usr/bin/ld.lld-18 /usr/bin/ld.lld \
    && ln -sf /usr/bin/llvm-ar-18 /usr/bin/llvm-ar \
    && ln -sf /usr/bin/llvm-ranlib-18 /usr/bin/llvm-ranlib \
    && ln -sf /usr/bin/llvm-objcopy-18 /usr/bin/llvm-objcopy \
    && ln -sf /usr/bin/llvm-objdump-18 /usr/bin/llvm-objdump \
    && ln -sf /usr/bin/llvm-readelf-18 /usr/bin/llvm-readelf \
    && ln -sf /usr/bin/llvm-strip-18 /usr/bin/llvm-strip

ENV PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk

RUN mkdir -p /tmp/sdk-extract "${PS5_PAYLOAD_SDK}" \
    && curl -fSL https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip -o /tmp/ps5-payload-sdk.zip \
    && unzip -q /tmp/ps5-payload-sdk.zip -d /tmp/sdk-extract \
    && if [ -d /tmp/sdk-extract/ps5-payload-sdk ]; then \
         cp -a /tmp/sdk-extract/ps5-payload-sdk/. "${PS5_PAYLOAD_SDK}/"; \
       else \
         cp -a /tmp/sdk-extract/. "${PS5_PAYLOAD_SDK}/"; \
       fi \
    && rm -rf /tmp/sdk-extract /tmp/ps5-payload-sdk.zip

WORKDIR /work
