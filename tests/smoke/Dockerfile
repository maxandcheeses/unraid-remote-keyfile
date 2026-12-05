# Stands in for an Unraid server in the smoke test: the plugin script needs bash, curl, openssl and util-linux (git: the flash backup check).
FROM debian:bookworm-slim
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends bash ca-certificates curl openssl procps util-linux bsdextrautils git >/dev/null \
 && rm -rf /var/lib/apt/lists/*
