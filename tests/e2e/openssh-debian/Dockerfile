ARG BASE=debian13
FROM debian:12@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6 AS debian12
FROM debian:13@sha256:db311a288aef4e4e0a3c2c1de9a948150774c7a16ac449fc117c899faff8902c AS debian13
FROM ubuntu:22.04@sha256:f8094bc50f643efc04935a4bc01e4050c7e117cfaefc6653c8215aa876f7762f AS ubuntu2204
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS ubuntu2404
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd AS ubuntu2604

FROM ${BASE}
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && ssh-keygen -A \
 && for k in /etc/ssh/ssh_host_*_key; do echo "HostCertificate $k-cert.pub"; done >> /etc/ssh/sshd_config
# Signed at start, not at build: a cached layer would keep an earlier run's CA.
CMD ["/bin/sh", "-c", "ssh-keygen -q -s /ca/ca -h -I e2e -n 127.0.0.1 /etc/ssh/ssh_host_*_key.pub && exec /usr/sbin/sshd -D -e"]
