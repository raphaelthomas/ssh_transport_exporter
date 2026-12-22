FROM erlang:29-alpine@sha256:4457b77a9439da412df215c6d7945cdac6bc6a1deedcaea5034e93895e2e282c
RUN apk add --no-cache openssh-keygen \
 && mkdir -p /etc/ssh-erlang \
 && ssh-keygen -q -t ed25519 -N "" -f /etc/ssh-erlang/ssh_host_ed25519_key
WORKDIR /app
COPY server.escript ./
CMD ["escript", "server.escript"]
