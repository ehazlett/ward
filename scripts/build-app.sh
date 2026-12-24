#!/bin/bash
# Builds Ward.app, signed so that it may use iCloud. Needs no account in Xcode: only a certificate in
# the keychain and a provisioning profile, so it can run in a VM.
#
#   scripts/build-app.sh [OUTPUT_DIR]            for use: Developer ID, iCloud's production database
#   WARD_PROFILE=… WARD_IDENTITY=… …             with another profile and certificate
#   WARD_VERSION=1.2.3 …                         its version; otherwise that of the last tag
#   WARD_TESTING=1 …                             a build that approves everything. Never install it
set -euo pipefail
cd "$(dirname "$0")/.."
out=${1:-.build/app}
profile=${WARD_PROFILE:-Signing/ward.provisionprofile}
identity=${WARD_IDENTITY:-Developer ID Application: Nytra, LLC (7YH9596K43)}
[ -f "$profile" ] || { echo "There is no profile at $profile" >&2; exit 1; }

path=.build flags=()
if [ -n "${WARD_TESTING:-}" ]; then path=.build-testing-app flags=(-Xswiftc -DWARD_TESTING); fi
swift build -c release --product ward --build-path "$path" ${flags[@]+"${flags[@]}"} --quiet
bin=$(swift build -c release --product ward --build-path "$path" ${flags[@]+"${flags[@]}"} --show-bin-path)/ward

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
security cms -D -i "$profile" >"$work/profile.plist" 2>/dev/null
allows() { /usr/libexec/PlistBuddy -c "Print :Entitlements:$1" "$work/profile.plist" 2>/dev/null; }
app_id=$(allows com.apple.application-identifier); team=${app_id%%.*}; bundle=${app_id#*.}
push=$(allows com.apple.developer.aps-environment)
[ "$bundle" = io.nytra.ward ] || { echo "$profile is for $bundle, not io.nytra.ward" >&2; exit 1; }

version=${WARD_VERSION:-$(git describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null || echo v0.0.0)}
commit=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
[ -z "$(git status --porcelain 2>/dev/null)" ] || commit="$commit, changed"

app=$work/Ward.app
mkdir -p "$app/Contents/MacOS"
cp "$bin" "$app/Contents/MacOS/ward"
cp "$profile" "$app/Contents/embedded.provisionprofile"
cat >"$app/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$bundle</string>
<key>CFBundleName</key><string>Ward</string>
<key>CFBundleExecutable</key><string>ward</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>${version#v}</string>
<key>CFBundleVersion</key><string>${version#v}</string>
<key>WardCommit</key><string>$commit</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>LSUIElement</key><true/>
</dict></plist>
P
# The database follows the certificate: production takes a schema that was deployed to it.
database=Development; [ "$push" = production ] && database=Production
cat >"$work/entitlements" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.application-identifier</key><string>$app_id</string>
<key>com.apple.developer.team-identifier</key><string>$team</string>
<key>com.apple.developer.aps-environment</key><string>$push</string>
<key>com.apple.developer.icloud-container-environment</key><string>$database</string>
<key>com.apple.developer.icloud-container-identifiers</key><array><string>iCloud.io.nytra.ward</string></array>
<key>com.apple.developer.icloud-services</key><array><string>CloudKit</string></array>
</dict></plist>
P
codesign --force --sign "$identity" --options runtime --entitlements "$work/entitlements" "$app"
codesign --verify --strict "$app"
mkdir -p "$out"; rm -rf "$out/Ward.app"; mv "$app" "$out/Ward.app"
echo "$out/Ward.app ($database)"
