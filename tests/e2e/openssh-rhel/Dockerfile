ARG BASE=rocky10
FROM rockylinux/rockylinux:8@sha256:e8a49c5403b687db05d4d67333fa45808fbe74f36e683cec7abb1f7d0f2338c6 AS rocky8
FROM rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4 AS rocky9
FROM rockylinux/rockylinux:10@sha256:d24beedc58f79b9e0e9289fedaa4fcbcbe692b1438883a86f177fd7c51053ca8 AS rocky10

FROM ${BASE}
RUN sed -i -e 's/^mirrorlist=/#mirrorlist=/' -e 's/^#baseurl=/baseurl=/' /etc/yum.repos.d/*.repo \
 && dnf install -y --disablerepo='*' --enablerepo=baseos openssh-server \
 && dnf clean all \
 && ssh-keygen -A \
 && for k in /etc/ssh/ssh_host_*_key; do echo "HostCertificate $k-cert.pub"; done >> /etc/ssh/sshd_config
# Signed at start, not at build: a cached layer would keep an earlier run's CA.
CMD ["/bin/sh", "-c", "ssh-keygen -q -s /ca/ca -h -I e2e -n 127.0.0.1 /etc/ssh/ssh_host_*_key.pub && exec /usr/sbin/sshd -D -e"]
