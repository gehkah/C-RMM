#!/bin/sh
# Compiles the Windows agent with the settings of this installation and pushes it to the internal feed.
# Runs once per "docker compose up"; does nothing if neither sources nor settings changed.
set -eu
: "${RMM_BASE_URL:?}" "${FEED_URL:?}" "${FEED_API_KEY:?}"
STATE_DIR="${STATE_DIR:-/state}"
DEFAULT_BRAND="C'RMM"; BRAND=${RMM_BRAND_NAME:-$DEFAULT_BRAND}
mkdir -p "$STATE_DIR"

hash=$( { find service kiosk desktop-help package tools app.ico VERSION build.sh -type f \
            -not -path '*/obj/*' -not -path '*/bin/*' -not -path 'package/tools/*' | LC_ALL=C sort | xargs sha256sum
          printf '%s|%s|%s|%s|%s' "$RMM_BASE_URL" "$BRAND" "${RMM_RUSTDESK_HOST:-}" "${RMM_RUSTDESK_KEY:-}" "${RMM_RUSTDESK_WEBSOCKET:-N}"; } | sha256sum | cut -d' ' -f1)
base=$(tr -d '[:space:]' < VERSION)
old_hash=""; old_base=""; rev=0
[ -f "$STATE_DIR/agent-build" ] && read -r old_hash old_base rev < "$STATE_DIR/agent-build"
if [ "$hash" = "$old_hash" ]; then echo "[agent-builder] up to date ($old_base.$rev)"; exit 0; fi
# Fourth digit counts rebuilds, so clients pick up changed settings as a regular update
if [ "$base" = "$old_base" ]; then rev=$((rev + 1)); else rev=1; fi
version="$base.$rev"
echo "[agent-builder] building crmm-agent $version for $RMM_BASE_URL"

work=$(mktemp -d); cp -R . "$work/"; cd "$work"
# Values are restricted to a harmless character set by install.sh and by the server at startup
render() { sed -i -e "s|__RMM_BASE_URL__|$RMM_BASE_URL|g" -e "s|__RMM_BRAND_NAME__|$BRAND|g" \
                  -e "s|__RMM_RUSTDESK_HOST__|${RMM_RUSTDESK_HOST:-}|g" -e "s|__RMM_RUSTDESK_KEY__|${RMM_RUSTDESK_KEY:-}|g" \
                  -e "s|__RMM_RUSTDESK_WEBSOCKET__|${RMM_RUSTDESK_WEBSOCKET:-N}|g" "$@"; }
render service/Service.cs kiosk/KioskClient.cs tools/*.ps1
dotnet build service/Service.csproj -c Release --no-restore -v q -o out -p:Version="$version"
dotnet build kiosk/Kiosk.csproj -c Release --no-restore -v q -o out -p:Version="$version"
mkdir -p package/tools
cp tools/*.ps1 app.ico out/CrmmAgent.exe out/CrmmKiosk.exe package/tools/
# Chocolatey must not create command line shims for these programs
touch package/tools/CrmmAgent.exe.ignore package/tools/CrmmKiosk.exe.ignore
dotnet pack package/Package.csproj -c Release --no-restore -v q -o pkg -p:AgentVersion="$version"
dotnet nuget push pkg/*.nupkg --source "$FEED_URL" --api-key "$FEED_API_KEY" --skip-duplicate --allow-insecure-connections

# Optional package: device information and help button on the desktop
dotnet build desktop-help/DesktopHelp.csproj -c Release --no-restore -v q -o out-help -p:Version="$version"
rm -rf package/tools; cp -R desktop-help/tools package/tools
cp out-help/CrmmDesktopHelp.exe package/tools/
touch package/tools/CrmmDesktopHelp.exe.ignore
cp desktop-help/crmm-desktop-help.nuspec package/crmm-agent.nuspec   # the only name Package.csproj knows
dotnet pack package/Package.csproj -c Release --no-restore -v q -o pkg-help -p:AgentVersion="$version"
dotnet nuget push pkg-help/*.nupkg --source "$FEED_URL" --api-key "$FEED_API_KEY" --skip-duplicate --allow-insecure-connections
echo "$hash $base $rev" > "$STATE_DIR/agent-build"
echo "[agent-builder] published crmm-agent and crmm-desktop-help $version"
