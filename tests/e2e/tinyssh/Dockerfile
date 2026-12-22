FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache tinyssh busybox-extras \
 && tinysshd-makekey /etc/tinyssh/sshkeydir
# TinySSH has no listener of its own.
CMD ["busybox-extras", "tcpsvd", "0.0.0.0", "22", "tinysshd", "-v", "/etc/tinyssh/sshkeydir"]
