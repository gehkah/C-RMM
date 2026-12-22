#!/bin/sh
# Background loop: package queue -> catalogue (if the feed changed) -> dashboard.
# The daily package cycle (most downloaded packages, own list, updates) runs alongside, see Process-RepoPackageQueue.ps1 -Background.
umask 077
export LD_LIBRARY_PATH="/app/server${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
D=/app/dashboard
PAUSE=/data/webroot/App_Data/upstream-pause
pwsh() { timeout "${PWSH_TIMEOUT:-3600}" /opt/pwsh/pwsh -NoLogo -NoProfile -NonInteractive -File "$@"; }
# After HTTP 403/429 from the community repository nothing is requested there until the pause is over
paused() { [ -f "$PAUSE" ] && [ "$(date +%s)" -lt "$(cat "$PAUSE" 2>/dev/null || echo 0)" ]; }
last_feed=none
last_run=0
cycle_pid=""
next_cycle=0
next_prune=0
rm -rf /data/tmp/import-*
trap '[ -z "$cycle_pid" ] || kill "$cycle_pid" 2>/dev/null; exit 0' TERM INT

# Offer the remote control client for this installation; later versions are built with ./rmmctl rustdesk-client
if [ -n "${RMM_RUSTDESK_KEY:-}" ]; then
    built=$(sed -n 's/^ *"version": *"\([0-9.]*\)".*/\1/p' /data/webroot/rustdesk-client.json 2>/dev/null)
    pwsh "$D/Build-RustDeskClient.ps1" -Version "${built:-latest}" || echo "[worker] RustDesk client not built, try again with ./rmmctl rustdesk-client"
fi

while :; do
    now=$(date +%s)
    # Own packages uploaded in the dashboard
    for f in /data/tmp/own-uploads/*.nupkg; do
        [ -e "$f" ] || break
        pwsh "$D/Publish-OwnPackage.ps1" -UploadDir /data/tmp/own-uploads || echo "[worker] publishing uploaded packages failed"
        break
    done
    if [ -f /data/webroot/App_Data/repo_queue.trigger ] && ! paused; then
        pwsh "$D/Process-RepoPackageQueue.ps1" || echo "[worker] package queue failed"
        last_run=0
    fi
    # Daily cycle: checks every 15 minutes whether there is something to do, continues where it stopped
    if [ -n "$cycle_pid" ] && ! kill -0 "$cycle_pid" 2>/dev/null; then wait "$cycle_pid" 2>/dev/null; cycle_pid=""; fi
    # Old versions, every 6 hours. Never during a cycle: it imports dependencies before the packages that need them.
    if [ "${KEEP_VERSIONS:-0}" != 0 ] && [ -z "$cycle_pid" ] && [ "$now" -ge "$next_prune" ]; then
        pwsh "$D/Remove-OldVersions.ps1" || echo "[worker] removing old versions failed"
        next_prune=$((now + 21600))
    fi
    # Started in the dashboard: a running cycle stops by itself when it sees the trigger, then a new one starts at once
    if [ -z "$cycle_pid" ] && [ -f /data/webroot/App_Data/package-cycle.trigger ] && ! paused; then
        rm -f /data/webroot/App_Data/package-cycle.trigger
        PWSH_TIMEOUT=86400 pwsh "$D/Process-RepoPackageQueue.ps1" -Background -ForceCycle &
        cycle_pid=$!
        next_cycle=$((now + 900))
    fi
    if [ -z "$cycle_pid" ] && [ "$now" -ge "$next_cycle" ] && ! paused; then
        PWSH_TIMEOUT=86400 pwsh "$D/Process-RepoPackageQueue.ps1" -Background &
        cycle_pid=$!
        next_cycle=$((now + 900))
    fi
    feed=$(find /feed/packages -name '*.nupkg' -printf '%p %T@\n' 2>/dev/null | sort | cksum)
    if [ "$feed" != "$last_feed" ] || [ ! -f /data/webroot/catalog.json ]; then
        pwsh "$D/Generate-ChocoCatalog.ps1" && last_feed=$feed && last_run=0
    fi
    now=$(date +%s)
    if [ $((now - last_run)) -ge "${DASHBOARD_INTERVAL:-60}" ]; then
        pwsh "$D/Generate-ClientDashboard.ps1" || echo "[worker] dashboard generation failed"
        last_run=$now
    fi
    sleep 5 &
    wait $!
done
