# Caddy with the CrowdSec modules (blocklist and web application firewall)
FROM caddy:2.11.9-builder-alpine AS build
# The Go compiler otherwise starts one process per core and runs out of memory on small servers
ENV GOFLAGS=-p=2 GOMAXPROCS=2 GOMEMLIMIT=1GiB
RUN xcaddy build v2.11.9 \
    --with github.com/hslatman/caddy-crowdsec-bouncer/http@v0.15.1 \
    --with github.com/hslatman/caddy-crowdsec-bouncer/appsec@v0.15.1

FROM caddy:2.11.9-alpine
COPY --from=build /usr/bin/caddy /usr/bin/caddy
