FROM python:3.15-alpine@sha256:13776e2caf0d34b5e76aedb7cec8682d4912b694e2cfda15ec7391124c1d211b
WORKDIR /app
COPY requirements.txt server.py ./
RUN pip install --no-cache-dir --root-user-action=ignore --require-hashes -r requirements.txt \
 && python -c "import asyncssh; asyncssh.generate_private_key('ssh-ed25519').write_private_key('ssh_host_ed25519_key')"
CMD ["python", "server.py"]
