# sysbench 1.0 from Debian trixie: libmariadb, TLS through the system OpenSSL,
# the same stack as the client app. Adds the "broad" workload (broad.lua).
#
# libmariadb3 is held at 11.8.6, from snapshot.debian.org. From 11.8.9 it runs
# TLS over its own BIO rather than the socket, and Barnacle cannot intercept
# that yet.
FROM debian:trixie-slim
ARG TARGETARCH
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends sysbench procps curl ca-certificates \
    && case "$TARGETARCH" in \
         arm64) sum=67f71525753dfec756090b47ec7793bd201f5f87 ;; \
         amd64) sum=e831c720bbdcbb6704288d31537b1f2f0443ae35 ;; \
       esac \
    && deb="libmariadb3_11.8.6-0+deb13u1_${TARGETARCH}.deb" \
    && curl -fsSLo "/tmp/$deb" "https://snapshot.debian.org/archive/debian/20260308T024530Z/pool/main/m/mariadb/$deb" \
    && echo "$sum  /tmp/$deb" | sha1sum -c - \
    && dpkg -i "/tmp/$deb" \
    && apt-mark hold libmariadb3 \
    && rm "/tmp/$deb" \
    && apt-get purge -y curl ca-certificates && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*
COPY broad.lua /usr/share/sysbench/broad.lua
ENTRYPOINT ["sysbench"]
