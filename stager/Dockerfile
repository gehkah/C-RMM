# PXE helper for existing Windows PCs, built from source
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS pxe-tool
WORKDIR /src
COPY pxe-tool/ .
RUN dotnet build CrmmPxeBoot.csproj -c Release -o /out

FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    STAGER_DATA_DIR=/data STAGER_HTTP_PORT=8080
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-pip python3-hivex libhivex-bin dnsmasq samba samba-common-bin \
      wimtools 7zip iproute2 procps curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/windowsstager
COPY requirements.txt .
RUN pip3 install --no-cache-dir --break-system-packages -r requirements.txt
COPY app app
COPY scripts scripts
COPY tests tests
COPY --from=pxe-tool /out/CrmmPxeBoot.exe app/static/tools/CrmmPxeBoot.exe
RUN sed -i 's/\r$//' scripts/*.sh && chmod +x scripts/*.sh
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s CMD curl -fsS "http://127.0.0.1:${STAGER_HTTP_PORT}/healthz" || exit 1
ENTRYPOINT ["/opt/windowsstager/scripts/entrypoint.sh"]
