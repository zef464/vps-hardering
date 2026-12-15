# Debian Bookworm/Trixie with systemd for CI (official slim images have no systemd).
ARG BASE_IMAGE=debian:12
FROM ${BASE_IMAGE}

ENV container=docker

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    dbus \
    openssh-server \
    sudo \
    systemd \
    systemd-sysv \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]