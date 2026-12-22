FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache dropbear \
 && mkdir -p /etc/dropbear \
 && dropbearkey -t ed25519 -f /etc/dropbear/dropbear_ed25519_host_key
CMD ["dropbear", "-F", "-E", "-r", "/etc/dropbear/dropbear_ed25519_host_key"]
