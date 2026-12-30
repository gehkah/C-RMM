# syntax=docker/dockerfile:1
FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
COPY pkg/lang/messages_en.json /src/pkg/lang/
# Path below which the reverse proxy serves the app
ARG RV_BASE_PATH=/rv/
RUN RV_BASE_PATH="$RV_BASE_PATH" npm run build

FROM golang:1.23-alpine AS source
WORKDIR /src
# Small servers: one compiler per core would run out of memory
ENV CGO_ENABLED=0 GOFLAGS=-p=2
COPY go.mod go.sum ./
RUN go mod download
COPY pkg/ ./pkg/
COPY server/ ./server/
COPY agent/ ./agent/
COPY cli/ ./cli/

# docker build --target test releasevault
FROM source AS test
RUN go vet ./... && go test ./...

FROM source AS build
RUN go build -trimpath -ldflags="-s -w" -o /out/releasevault-server ./server/cmd/server && \
    d=/out/downloads && mkdir -p $d && \
    GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $d/releasevault-agent-linux-amd64 ./agent/cmd/agent && \
    GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $d/releasevault-agent-linux-arm64 ./agent/cmd/agent && \
    GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $d/releasevault-agent-windows-amd64.exe ./agent/cmd/agent && \
    GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $d/rvcli-linux-amd64 ./cli/cmd/rvcli && \
    GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $d/rvcli-windows-amd64.exe ./cli/cmd/rvcli && \
    cp cli/push_release.py cli/push_release.ps1 $d/

FROM alpine:3.21
RUN apk add --no-cache ca-certificates git openssh-client-default tzdata curl && \
    adduser -D -H -u 1000 vault && mkdir /data && chown vault:vault /data && chmod 700 /data
WORKDIR /app
COPY --from=build /out/releasevault-server ./
COPY --from=build /out/downloads ./downloads
COPY HANDBUCH.md ./downloads/Vault-Handbuch.md
COPY HANDBOOK.md ./downloads/Vault-Handbook.md
COPY --from=web /src/web/dist ./web/dist
ENV RV_LISTEN_ADDR=:8080 RV_DATA_DIR=/data TMPDIR=/data/tmp RV_WEB_DIST_DIR=/app/web/dist RV_DOWNLOADS_DIR=/app/downloads
USER vault
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/app/releasevault-server"]
