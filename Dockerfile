# Multi-stage Dockerfile for LanKinetix Local Read-Only MCP Server & CLI
# Satisfies Glama automated safety/quality inspection, Smithery stdio builds,
# and Official MCP Registry OCI distribution (ghcr.io/affinity-ops/lankinetix-cli).

FROM dart:stable AS build

WORKDIR /src
COPY pubspec.yaml pubspec.lock ./
RUN dart pub get --enforce-lockfile

COPY bin/ ./bin/
COPY lib/ ./lib/
COPY assets/ ./assets/

RUN mkdir -p /out && dart compile exe bin/lankinetix.dart -o /out/lankinetix

FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="LanKinetix Local Read-Only MCP Server & CLI"
LABEL org.opencontainers.image.description="Local-first, zero-cloud, strictly read-only LAN & Wi-Fi forensics CLI and MCP server with permanent Hardware Safe-Mode (TCP 8080, 8081, 9100-9102 quarantined)."
LABEL org.opencontainers.image.url="https://lankinetix.com"
LABEL org.opencontainers.image.source="https://github.com/affinity-ops/lankinetix-cli"
LABEL org.opencontainers.image.licenses="GPL-3.0-only"
LABEL io.modelcontextprotocol.server.name="io.github.affinity-ops/lankinetix-cli"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --shell /usr/sbin/nologin lankinetix

WORKDIR /app
COPY --from=build /out/lankinetix /app/lankinetix
COPY --from=build /src/assets/oui_vendors.bin.gz /app/assets/oui_vendors.bin.gz
COPY --from=build /src/assets/tcp_services.bin.gz /app/assets/tcp_services.bin.gz

RUN chmod 0755 /app/lankinetix \
    && chown -R lankinetix:lankinetix /app

USER lankinetix

ENTRYPOINT ["/app/lankinetix"]
CMD ["mcp", "--no-color"]
