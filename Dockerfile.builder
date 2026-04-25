FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        binutils-mingw-w64-i686 \
        ca-certificates \
        g++-mingw-w64-i686-win32 \
        make \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
