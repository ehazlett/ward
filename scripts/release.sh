#!/bin/bash
# Makes a release: the app, notarized by Apple, and the Homebrew cask that installs it.
#
# With it goes the client for Linux VMs, which takes Go to build.
#
#   scripts/release.sh build 1.2.3 [--space NAME] [--set NAME]    tests, builds and notarizes; publishes nothing
#   scripts/release.sh publish 1.2.3                              tags it, and puts it on GitHub and in the tap
#
# Notarizing takes an App Store Connect key, as ASC_KEY_ID, ASC_ISSUER_ID and ASC_KEY_P8_BASE64 (the .p8
# file in base64). It comes from Ward: --space and --set say where it is (set app-store, unless told).
# Publishing first runs a check of your own on the commit, such as a build on another machine. It gets the
# commit's id, and a failure stops the release:  git config ward.releaseCheck /path/to/command
#   --skip-notarize    with build: to try the rest. Such a build cannot be published
set -euo pipefail
cd "$(dirname "$0")/.."
repo=${WARD_REPO:-ehazlett/ward} tap=${WARD_TAP:-ehazlett/homebrew-tap} remote=${WARD_REMOTE:-origin}
github=${WARD_GITHUB:-https://github.com} tap_url=${WARD_TAP_URL:-$github/$tap.git}
# Git signs in to GitHub as gh does.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.https://github.com.helper GIT_CONFIG_VALUE_0='!gh auth git-credential'
die() { echo "release: $*" >&2; exit 1; }

# Runs with the key in the environment, so that nothing else here ever has it.
if [ "${1:-}" = notarize-with-key ]; then
  key=$(mktemp -d); trap 'rm -rf "$key"' EXIT
  (umask 077; printf %s "$ASC_KEY_P8_BASE64" | base64 -d >"$key/key.p8")
  auth=(--key "$key/key.p8" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID")
  xcrun notarytool submit "$2" "${auth[@]}" --wait --timeout 30m --output-format json >"$key/answer" || true
  field() { plutil -extract "$1" raw -o - "$key/answer" 2>/dev/null || true; }
  [ "$(field status)" = Accepted ] && exit
  cat "$key/answer" >&2
  id=$(field id); [ -z "$id" ] || xcrun notarytool log "$id" "${auth[@]}" >&2 || true
  exit 1
fi

verb=${1:-} version=${2:-}
[[ $verb = build || $verb = publish ]] || die "say build or publish, as in: scripts/release.sh build 1.2.3"
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "a version is three numbers, such as 1.2.3"
shift 2
space=() set=app-store notarize=1
while [ $# -gt 0 ]; do
  case $1 in
    --space) space=(--space "${2:?}"); shift 2 ;;
    --set) set=${2:?}; shift 2 ;;
    --skip-notarize) notarize=; shift ;;
    *) die "there is no option $1" ;;
  esac
done
dist=.build/dist/$version app=.build/dist/$version/Ward.app zip=.build/dist/$version/Ward-$version.zip cask=.build/dist/$version/ward.rb
guests=("$dist/ward-linux-arm64" "$dist/ward-linux-amd64" "$dist/ward-linux.sha256")
[ -z "$(git status --porcelain)" ] || die "there are changes that are not committed"
! git rev-parse -q --verify "refs/tags/v$version" >/dev/null || [ "$verb" = publish ] || die "there is a v$version already"
info() { plutil -extract "$1" raw -o - "$app/Contents/Info.plist"; }

if [ "$verb" = build ]; then
  command -v go >/dev/null || die "Go is needed for the client for VMs: https://go.dev/dl"
  rm -rf "$dist"; mkdir -p "$dist"
  echo "Testing…"
  swift test --parallel >"$dist/unit.log" 2>&1 & unit=$!
  scripts/e2e.sh >"$dist/e2e.log" 2>&1 & e2e=$!
  (cd guest && go vet ./... && go test ./...) >"$dist/guest.log" 2>&1 & client=$!
  bad=; wait $unit || bad="unit tests failed: $dist/unit.log"; wait $client || bad="$bad the client's tests failed: $dist/guest.log"; wait $e2e || bad="$bad end-to-end checks failed: $dist/e2e.log"
  [ -z "$bad" ] || die "$bad"

  WARD_VERSION=$version scripts/build-app.sh "$dist"
  WARD_VERSION=$version scripts/build-guest.sh "$dist"
  (cd "$dist" && shasum -a 256 ward-linux-arm64 ward-linux-amd64 >ward-linux.sha256)
  # Without a pipe: grep -q ends at the first match, which would fail what writes to it, and with it the check.
  if grep -qa WARD_TEST_ "$app/Contents/MacOS/ward"; then die "this is a test build, which approves everything"; fi
  [ "$("$app/Contents/MacOS/ward" version)" = "ward $version ($(git rev-parse --short HEAD))" ] || die "the app does not say it is $version"
  # Clients in VMs update themselves from this, and can't be fixed from here if it changes: the repository's address,
  # these files' names, the format of their checksums, and a version that is "1.2.3 (COMMIT)". guest/update.go has the rest.
  for guest in "${guests[@]:0:2}"; do
    grep -qaF "$version ($(git rev-parse --short HEAD))" "$guest" || die "$guest does not say it is $version"
  done
  if [ -n "$notarize" ]; then
    echo "Notarizing: Ward asks for the key, and Apple takes a few minutes…"
    ditto -c -k --keepParent "$app" "$dist/upload.zip"
    ward run ${space[@]+"${space[@]}"} --set "$set" -- "$0" notarize-with-key "$dist/upload.zip" || die "Apple did not take it"
    rm "$dist/upload.zip"
    xcrun stapler staple -q "$app"
    spctl --assess --type execute "$app" || die "macOS would not run it"
  fi
  ditto -c -k --keepParent "$app" "$zip"
  sed -e "s|@VERSION@|$version|" -e "s|@SHA256@|$(shasum -a 256 "$zip" | cut -d' ' -f1)|" -e "s|@REPO@|$repo|g" scripts/ward.rb.in >"$cask"
  echo "Made $zip, $cask and ${guests[*]}"
  [ -n "$notarize" ] && echo "Next: scripts/release.sh publish $version" || echo "It is not notarized, so it cannot be published."
  exit
fi

[ -f "$zip" ] && [ -f "$cask" ] || die "build it first: scripts/release.sh build $version"
grep -q "$(shasum -a 256 "$zip" | cut -d' ' -f1)" "$cask" || die "$zip is not the one the cask is for. Build it again"
(cd "$dist" && shasum -a 256 -c --quiet ward-linux.sha256) || die "the client for VMs is not the one that was built. Build it again"
xcrun stapler validate -q "$app" >/dev/null || die "it is not notarized"
[ "$(info WardCommit)" = "$(git rev-parse --short HEAD)" ] || die "it was built from $(info WardCommit), and this is another commit"

check=$(git config --get --type=path ward.releaseCheck) || die "no check is set. See the top of this script"

# Each step can be done again, for when a later one fails.
git push "$remote" HEAD:main
echo "Checking…"
"$check" "$(git rev-parse HEAD)" || die "the check failed, so nothing was tagged or published"
git rev-parse -q --verify "refs/tags/v$version" >/dev/null || git tag -a "v$version" -m "Ward $version"
[ "$(git rev-parse "v$version^{commit}")" = "$(git rev-parse HEAD)" ] || die "v$version is another commit"
git push "$remote" "v$version"
if gh release view "v$version" --repo "$repo" >/dev/null 2>&1; then gh release upload "v$version" "${guests[@]}" --repo "$repo" --clobber
else gh release create "v$version" "$zip" "${guests[@]}" --repo "$repo" --verify-tag --title "Ward $version" --generate-notes; fi
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
curl -fsSL "$github/$repo/releases/download/v$version/Ward-$version.zip" -o "$work/ward.zip" || die "it cannot be downloaded from $github/$repo"
cmp -s "$work/ward.zip" "$zip" || die "what GitHub has is not what was built"
git clone -q --depth 1 "$tap_url" "$work/tap"
mkdir -p "$work/tap/Casks"; cp "$cask" "$work/tap/Casks/ward.rb"
git -C "$work/tap" add Casks/ward.rb
git -C "$work/tap" diff --cached --quiet || { git -C "$work/tap" commit -qm "ward $version"; git -C "$work/tap" push -q origin HEAD; }
echo "Published. To update: brew update && brew upgrade ward"
