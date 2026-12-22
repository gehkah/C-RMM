# RustDesk client in the browser: one isolated desktop session (own Unix user) per technician, shown through noVNC.
FROM debian:13-slim
# latest = newest stable release at build time, or a fixed version such as 1.5.5
ARG RUSTDESK_VERSION=latest
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl jq python3-aiohttp python3-jeepney tini xauth novnc tigervnc-standalone-server tigervnc-tools openbox \
        dbus-daemon x11-xkb-utils xkb-data xdg-utils libgl1-mesa-dri libegl1 fonts-dejavu-core fonts-noto-color-emoji \
 && rel=latest; [ "$RUSTDESK_VERSION" = latest ] || rel="tags/$RUSTDESK_VERSION"; set -e \
 && arch=$(uname -m) \
 && curl -fsSL "https://api.github.com/repos/rustdesk/rustdesk/releases/$rel" -o /tmp/rel.json \
 && jq -r --arg a "-$arch.deb" '.assets[] | select(.name | endswith($a)) | "\(.browser_download_url) \(.digest)"' /tmp/rel.json > /tmp/asset \
 && read -r url digest < /tmp/asset && case "$digest" in sha256:*) ;; *) echo "no checksum for $url"; exit 1;; esac \
 && curl -fsSL "$url" -o /tmp/rustdesk.deb && echo "${digest#sha256:}  /tmp/rustdesk.deb" | sha256sum -c - \
 && apt-get install -y --no-install-recommends /tmp/rustdesk.deb \
 && rm -rf /tmp/* /var/lib/apt/lists/* /etc/xdg/openbox/autostart \
 && for i in $(seq -w 1 20); do useradd --no-create-home --home-dir /sessions/tech$i --shell /usr/sbin/nologin tech$i; done
COPY server.py connect.py session.sh openbox.xml /app/
COPY static/ /app/static/
RUN sed -i 's/\r$//' /app/session.sh && chmod 0755 /app/session.sh
EXPOSE 8080
ENTRYPOINT ["tini", "--", "python3", "-u", "/app/server.py"]
