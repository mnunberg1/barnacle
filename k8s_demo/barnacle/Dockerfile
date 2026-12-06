# Barnacle for Kubernetes: the daemon, the agent, the ERTL library and the CLI.
# Built from the repository root, on top of the controller's toolchain image:
#
#   docker build -t barnacle-ctl dev
#   docker build -t barnacle:1 -f k8s_demo/barnacle/Dockerfile .
FROM barnacle-ctl AS build
COPY Makefile /src/Makefile
COPY bin /src/bin
COPY src /src/src
RUN make -C /src -j"$(nproc)" all

FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        libbpf1 libelf1t64 zlib1g libevent-2.1-7t64 libyaml-cpp0.8 python3 procps \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/lib/libvalkey.so* /usr/local/lib/
RUN ldconfig
COPY --from=build /src/build/bncl-daemon /src/build/libbnclagent.so /src/build/libbnclattach.so \
                  /src/build/barnacle /opt/barnacle/
ENV PATH="/opt/barnacle:${PATH}" BARNACLE_CONF=/etc/barnacle/barnacle.conf
CMD ["bncl-daemon", "-c", "/etc/barnacle/barnacle.conf", "--monitor=on"]
