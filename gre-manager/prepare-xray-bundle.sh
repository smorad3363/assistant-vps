#!/usr/bin/env bash
# Download a pinned, integrity-checked optional runtime archive; never install/start Xray.
set -euo pipefail
dest=${1:?package directory required}
version=26.12.22
case "$(uname -m)" in
  x86_64) name=Xray-linux-64.zip; digest=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e ;;
  aarch64) name=Xray-linux-arm64-v8a.zip; digest=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6 ;;
  *) echo "Optional Xray bundle: unsupported architecture"; exit 0 ;;
esac
mkdir -p "$dest/vendor/xray"
target="$dest/vendor/xray/$name"
verified(){ [ -f "$1" ] && printf '%s  %s\n' "$digest" "$1" | sha256sum -c --status; }
if ! verified "$target"; then
  for old in "/opt/gremgr/current/vendor/xray/$name" "/opt/gremgr/nord-pilot/vendor/xray/$name"; do
    if verified "$old"; then cp "$old" "$target"; break; fi
  done
fi
if ! verified "$target"; then
  tmp=$(mktemp "$dest/vendor/xray/.download-XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL --retry 2 --connect-timeout 10 --max-time 120 "https://github.com/XTLS/Xray-core/releases/download/v$version/$name" -o "$tmp"
  verified "$tmp"
  mv -f "$tmp" "$target"
  trap - EXIT
fi
verified "$target"
chmod 644 "$target"
printf '%s\n' "$version" > "$dest/vendor/xray/VERSION"
printf '%s  %s\n' "$digest" "$name" > "$dest/vendor/xray/SHA256SUMS"
echo "Optional Xray archive verified: $version ($name)"
