#!/bin/sh
# Download the relay-proxy binary of the release that "stable" points at (no build on the runner). Usage: fetch-proxy.sh <central repo> <dest>
set -e
repo="$1"; dest="$2"
sha=$(curl -fsS "https://api.github.com/repos/$repo/git/ref/tags/stable" | python3 -c 'import json,sys;print(json.load(sys.stdin)["object"]["sha"])')
tag=$(curl -fsS "https://api.github.com/repos/$repo/git/matching-refs/tags/v" | python3 -c '
import json,sys
sha=sys.argv[1]
t=sorted((r["ref"][10:] for r in json.load(sys.stdin) if r["object"]["sha"]==sha),reverse=True)
print(t[0] if t else "")' "$sha")
[ -n "$tag" ] || { echo "no release tag at stable" >&2; exit 1; }
curl -fsSL -o "$dest" "https://github.com/$repo/releases/download/$tag/relay-proxy-linux-x64"
curl -fsSL "https://github.com/$repo/releases/download/$tag/relay-proxy-linux-x64.sha256" | awk -v f="$dest" '{print $1"  "f}' | sha256sum -c -
chmod +x "$dest"
