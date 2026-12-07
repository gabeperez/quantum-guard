#!/bin/zsh
# Publishes a release built by release.sh, then points the Homebrew cask at it.
# Usage: scripts/publish.sh <version> "<release notes>"
# Stops at the first error, so a release never ships with a stale cask unnoticed.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:?usage: scripts/publish.sh <version> "<release notes>"}
NOTES=${2:?usage: scripts/publish.sh <version> "<release notes>"}
DMG="dist/Quantum-Guard-$VERSION.dmg"
[[ -f $DMG && -f dist/appcast.xml ]] || { echo "✗ Run release.sh first: $DMG or dist/appcast.xml is missing" >&2; exit 1; }
grep -q "sparkle:shortVersionString>$VERSION<" dist/appcast.xml || { echo "✗ dist/appcast.xml isn't for $VERSION" >&2; exit 1; }

gh release create "v$VERSION" "$DMG" dist/appcast.xml --target "$(git rev-parse HEAD)" \
  --title "Quantum Guard $VERSION" --latest --notes "$NOTES"

if ! scripts/update-cask.sh "$VERSION"; then
  echo "✗ The release is live but the Homebrew cask was NOT updated. Rerun: scripts/update-cask.sh $VERSION" >&2
  exit 1
fi

# Confirm Homebrew itself now resolves the new version.
brew tap gabeperez/tap >/dev/null 2>&1 || true
git -C "$(brew --repository gabeperez/tap)" pull -q --ff-only
brew trust --cask gabeperez/tap/quantum-guard >/dev/null   # our own tap; Homebrew 7 needs this to read it
got=$(HOMEBREW_NO_AUTO_UPDATE=1 brew info --cask --json=v2 gabeperez/tap/quantum-guard | python3 -c 'import json,sys; print(json.load(sys.stdin)["casks"][0]["version"])')
[[ $got == "$VERSION" ]] || { echo "✗ brew info shows $got, expected $VERSION" >&2; exit 1; }
echo "✓ Released $VERSION, and brew installs it"
