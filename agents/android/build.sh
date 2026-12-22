#!/bin/bash
# Compiles and signs the Android app for this installation. Does nothing if neither sources nor settings changed.
set -euo pipefail
: "${RMM_BASE_URL:?}" "${RMM_AUTH_URL:?}"
DEFAULT_BRAND="C'RMM"; BRAND=${RMM_BRAND_NAME:-$DEFAULT_BRAND}
KEYS="${KEY_DIR:-/keys}"; OUT="${OUT_DIR:-/data/webroot/Android}"
BT="$ANDROID_HOME/build-tools/34.0.0"; JAR="$ANDROID_HOME/platforms/android-34/android.jar"
export HOME=/tmp
umask 077

hash=$( { find AndroidManifest.xml VERSION assets java res build.sh -type f | LC_ALL=C sort | xargs sha256sum
          printf '%s|%s|%s|%s' "$RMM_BASE_URL" "$RMM_AUTH_URL" "$BRAND" "${RMM_RUSTDESK_WEB_URL:-}"; } | sha256sum | cut -d' ' -f1)
if [ -f "$OUT/crmm.apk" ] && [ "$(cat "$KEYS/last-build" 2>/dev/null)" = "$hash" ]; then echo "[android-builder] up to date"; exit 0; fi

name=$(tr -d '[:space:]' < VERSION)
code=$(( ($(date +%s) - 1767225600) / 60 ))   # minutes since 2026: every build is an update for installed apps
echo "[android-builder] building $name ($code) for $RMM_BASE_URL"
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
mkdir -p "$w/src/crmm/mobile" "$w/gen" "$w/classes" "$w/dex"
cp -r res assets AndroidManifest.xml "$w/"; cp java/*.java "$w/src/crmm/mobile/"
mkdir -p "$w/res/values"
label=$(printf '%s' "$BRAND" | sed "s/'/\\\\&/g")   # Android string resources need a backslash before an apostrophe
# Values are restricted to a harmless character set by install.sh and by the server at startup
printf '<?xml version="1.0" encoding="utf-8"?>\n<resources><string name="app_name">%s</string></resources>\n' "$label" > "$w/res/values/strings.xml"
find "$w/src" "$w/assets" "$w/AndroidManifest.xml" -type f -exec sed -i \
    -e "s|__APP_PACKAGE__|crmm.mobile|g" -e "s|__TENANT_KEY__|crmm|g" -e "s|__APP_NAME__|$BRAND|g" -e "s|__SHORT_NAME__|$BRAND|g" \
    -e "s|__BASE_URL__|$RMM_BASE_URL|g" -e "s|__AUTH_URL__|$RMM_AUTH_URL|g" -e "s|__RMT_URL__|${RMM_RUSTDESK_WEB_URL:-}|g" \
    -e "s|__ACCENT_HEX__|#2f8fff|g" -e "s|__ACCENT2_HEX__|#38e1ff|g" -e "s|__BG_HEX__|#080d1a|g" \
    -e "s|__VERSION_NAME__|$name|g" -e "s|__VERSION_CODE__|$code|g" {} +

"$BT/aapt2" compile --dir "$w/res" -o "$w/res.zip"
"$BT/aapt2" link -o "$w/app.apk" -I "$JAR" --manifest "$w/AndroidManifest.xml" -A "$w/assets" --java "$w/gen" --auto-add-overlay "$w/res.zip"
find "$w/src" "$w/gen" -name '*.java' > "$w/files"
javac -nowarn -encoding UTF-8 -source 8 -target 8 -bootclasspath "$JAR" -d "$w/classes" @"$w/files" 2>&1 | grep -v '^warning\|^Note\|^[0-9]* warning' || true
[ -f "$w/classes/crmm/mobile/MainActivity.class" ] || { echo "[android-builder] compilation failed" >&2; exit 1; }
find "$w/classes" -name '*.class' -print0 | xargs -0 "$BT/d8" --lib "$JAR" --min-api 28 --output "$w/dex"
(cd "$w/dex" && zip -q "$w/app.apk" classes.dex)
"$BT/zipalign" -f -p 4 "$w/app.apk" "$w/aligned.apk"

# The key must stay the same for the lifetime of the installation, otherwise phones refuse updates. It is part of ./rmmctl backup.
if [ ! -s "$KEYS/app.p12" ]; then
    od -An -N32 -tx1 /dev/urandom | tr -d ' \n' > "$KEYS/app.pwd"
    keytool -genkeypair -keystore "$KEYS/app.p12" -storetype PKCS12 -alias crmm -keyalg RSA -keysize 4096 -sigalg SHA256withRSA \
        -validity 10950 -storepass:file "$KEYS/app.pwd" -dname "CN=${RMM_BASE_URL#https://}" 2>/dev/null
fi
"$BT/apksigner" sign --ks "$KEYS/app.p12" --ks-key-alias crmm --ks-pass "file:$KEYS/app.pwd" --out "$w/crmm.apk" "$w/aligned.apk"
"$BT/apksigner" verify "$w/crmm.apk"

mkdir -p "$OUT"
cp "$w/crmm.apk" "$OUT/crmm.apk.tmp"
printf '{"packageId":"crmm.mobile","versionName":"%s","versionCode":%s}' "$name" "$code" > "$OUT/crmm.apk.meta.json"
mv "$OUT/crmm.apk.tmp" "$OUT/crmm.apk"
echo "$hash" > "$KEYS/last-build"
echo "[android-builder] done, download in the dashboard: Android App"
