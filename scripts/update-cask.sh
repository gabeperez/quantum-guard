#!/bin/zsh
# Points the Homebrew cask (gabeperez/homebrew-tap) at a published release. Run after `gh release create`.
# Usage: scripts/update-cask.sh 0.3.5
set -euo pipefail
VERSION=${1:?usage: scripts/update-cask.sh <version>}
TAP=gabeperez/homebrew-tap
FILE=Casks/quantum-guard.rb

digest=$(gh release view "v$VERSION" -R gabeperez/quantum-guard --json assets \
  -q ".assets[]|select(.name==\"Quantum-Guard-$VERSION.dmg\")|.digest")
[[ $digest == sha256:* ]] || { echo "No published Quantum-Guard-$VERSION.dmg on v$VERSION" >&2; exit 1; }
sha=${digest#sha256:}

sha_file=$(gh api "repos/$TAP/contents/$FILE" -q .sha)
gh api "repos/$TAP/contents/$FILE" -q .content | base64 -D \
  | sed -E "s/^  version \".*\"/  version \"$VERSION\"/; s/^  sha256 \".*\"/  sha256 \"$sha\"/" > "${TMPDIR:-/tmp}/qg-cask.rb"
grep -q "version \"$VERSION\"" "${TMPDIR:-/tmp}/qg-cask.rb" && grep -q "$sha" "${TMPDIR:-/tmp}/qg-cask.rb"
gh api -X PUT "repos/$TAP/contents/$FILE" -f message="quantum-guard $VERSION" -f sha="$sha_file" \
  -f content="$(base64 < "${TMPDIR:-/tmp}/qg-cask.rb")" \
  -f "committer[name]=gabe" -f "committer[email]=10750190+gabeperez@users.noreply.github.com" -q .commit.sha
echo "✓ Cask points at $VERSION"
