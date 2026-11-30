FROM python:3.12-slim@sha256:2f17fc044b579bab302c2e8054d3a686e2cb9a83de48e70534b94cd8ebbe06a9

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 10001 tether \
    && useradd --uid 10001 --gid tether --create-home --home-dir /home/tether tether

WORKDIR /app
COPY pyproject.toml README.md ./
COPY tethergate ./tethergate
RUN pip install --no-cache-dir . \
    && install -d -o tether -g tether -m 0700 /data /run/tethergate

USER tether
ENV TETHER_DATA=/data \
    TETHER_SOCKET=/run/tethergate/control.sock \
    TETHER_MCP_SOCKET=/run/tethergate/mcp.sock

VOLUME ["/data"]
EXPOSE 8787 8788 8789
STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["tethergate", "healthcheck"]

ENTRYPOINT ["tethergate"]
CMD ["serve"]
