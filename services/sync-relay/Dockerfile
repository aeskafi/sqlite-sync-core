FROM python:3.13-slim

WORKDIR /app

RUN groupadd --system relay && useradd --system --gid relay --home /app relay

COPY packages/sync-core /app/packages/sync-core
COPY services/sync-relay /app/services/sync-relay

RUN pip install --no-cache-dir cryptography argon2-cffi

ENV PYTHONPATH=/app/packages/sync-core:/app/services/sync-relay
ENV SYNC_RELAY_HOST=0.0.0.0
ENV SYNC_RELAY_PORT=8443
ENV SYNC_RELAY_DB_PATH=/data/relay.sqlite

RUN mkdir -p /data && chown -R relay:relay /data /app
USER relay

VOLUME ["/data"]
EXPOSE 8443

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8443/healthz')"

CMD ["python3", "-m", "sync_relay.server"]
