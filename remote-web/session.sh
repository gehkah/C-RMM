#!/bin/sh
# Desktop of one technician. Runs as the technician's own Unix user inside dbus-run-session; $1 = display number
set -u
umask 077
export DISPLAY=":$1" XAUTHORITY="$HOME/xauth" LIBGL_ALWAYS_SOFTWARE=1 GDK_BACKEND=x11 NO_AT_BRIDGE=1
xauth -q add "$DISPLAY" . "$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
Xvnc "$DISPLAY" -auth "$XAUTHORITY" -rfbunixpath "$HOME/vnc" -rfbunixmode 0600 -rfbport -1 -SecurityTypes None -nolisten tcp \
    -geometry 1280x800 -depth 24 -AcceptSetDesktopSize=1 -AlwaysShared -desktop RustDesk &
xvnc=$!
i=0; while [ ! -S "$HOME/vnc" ] && [ $i -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
setxkbmap -layout "$KEYBOARD_LAYOUT" -variant "$KEYBOARD_VARIANT" || setxkbmap -layout us
tigervncconfig -nowin &        # clipboard between browser and session
openbox --config-file /app/openbox.xml &
printf '%s' "$DBUS_SESSION_BUS_ADDRESS" > "$HOME/bus"
# The main window lives as long as the session, connections open as further windows or tabs
while kill -0 $xvnc 2>/dev/null; do rustdesk; sleep 2; done
