FROM python:3.12-slim

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY mcp_pi ./mcp_pi

RUN pip install --no-cache-dir . \
    && mkdir -p /workspaces

WORKDIR /workspaces

ENV MCP_PI_HOST=0.0.0.0 \
    MCP_PI_PORT=8765 \
    MCP_PI_PATH=/mcp \
    MCP_PI_WORKSPACE_ROOT=/workspaces

COPY docker-entrypoint.sh /docker-entrypoint.sh
RUN chmod 0755 /docker-entrypoint.sh

EXPOSE 8765

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["mcp-pi"]
