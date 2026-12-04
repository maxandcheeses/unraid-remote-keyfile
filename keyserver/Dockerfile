# Remote Keyfile key server: hands out Unraid array passphrases over mutual TLS 1.3.
FROM python:3.13-alpine
ARG VERSION=dev
LABEL org.opencontainers.image.title="Remote Keyfile key server" \
      org.opencontainers.image.description="Hands out Unraid array passphrases at boot over mutual TLS, for the Remote Keyfile plugin" \
      org.opencontainers.image.source="https://github.com/maxandcheeses/unraid-remote-keyfile" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.version="$VERSION"
RUN apk add --no-cache openssl \
 && install -d -m 700 /data
COPY keyserver.py /usr/local/bin/keyserver
RUN chmod 755 /usr/local/bin/keyserver
ENV DATA_DIR=/data PORT=8443 ADMIN_PORT=8444
VOLUME /data
EXPOSE 8443 8444
# Plain TCP check: anything more needs a client certificate.
HEALTHCHECK --interval=60s --timeout=5s CMD python3 -c "import os,socket; socket.create_connection(('127.0.0.1', int(os.environ['PORT'])), 3)"
# Starts as root only to read the mounted secret and fix /data ownership, then runs as RUN_UID (default 10001).
ENTRYPOINT ["keyserver"]
CMD ["serve"]
