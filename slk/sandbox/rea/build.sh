#!/bin/sh
# Build the slk-rea image with Apple's `container`. Needs a local Ghidra 12.2+ install
# (GHIDRA_INSTALL_DIR, default: Homebrew's). The host's Ghidra is only copied, never modified.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
ghidra=${GHIDRA_INSTALL_DIR:-/opt/homebrew/opt/ghidra/libexec}
[ -f "$ghidra/Ghidra/application.properties" ] || { echo "no Ghidra at $ghidra" >&2; exit 1; }
ctx=$(mktemp -d "${TMPDIR:-/tmp}/slk-rea-build.XXXXXX")
trap 'rm -rf "$ctx"' EXIT
cp "$here/Containerfile" "$here/package.json" "$here/package-lock.json" "$ctx/"
cp -cR "$ghidra/." "$ctx/ghidra" 2>/dev/null || cp -R "$ghidra/." "$ctx/ghidra"
container build --progress plain -t "${SLK_REA_IMAGE:-slk-rea:7.2.0}" -f "$ctx/Containerfile" "$ctx"
