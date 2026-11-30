FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 remote \
    && useradd --uid 10001 --gid remote --create-home --home-dir /home/remote remote

WORKDIR /app
COPY pyproject.toml README.md ./
COPY remote_mcp ./remote_mcp
RUN pip install --no-cache-dir . \
    && install -d -o remote -g remote -m 0700 /data /run/remote-mcp

USER remote
ENV REMOTE_MCP_DATA=/data \
    REMOTE_MCP_SOCKET=/run/remote-mcp/control.sock

VOLUME ["/data"]
EXPOSE 8787 8788
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["remote-mcp", "healthcheck"]

ENTRYPOINT ["remote-mcp"]
CMD ["serve"]
