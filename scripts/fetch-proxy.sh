#!/bin/sh
# Download the relay-proxy binary of the release that "stable" points at (no build on the runner), or of the given release tag. Usage: fetch-proxy.sh <central repo> <dest> [release tag]
set -e
repo="$1"; dest="$2"; given="$3"
refs=$(git ls-remote --tags "https://github.com/$repo.git" 'refs/tags/stable' 'refs/tags/v*')   # git protocol: no API rate limit on shared runner IPs
tag=$given
[ -n "$tag" ] || tag=$(printf '%s\n' "$refs" | awk '$2=="refs/tags/stable"{s=$1} {r[NR]=$0} END{for(i=1;i<=NR;i++){split(r[i],a," "); if(a[1]==s && a[2]!="refs/tags/stable"){sub("refs/tags/","",a[2]); print a[2]}}}' | sort -r | head -1)
[ -n "$tag" ] || { echo "no release tag at stable" >&2; exit 1; }
curl -fsSL -o "$dest" "https://github.com/$repo/releases/download/$tag/relay-proxy-linux-x64"
curl -fsSL "https://github.com/$repo/releases/download/$tag/relay-proxy-linux-x64.sha256" | awk -v f="$dest" '{print $1"  "f}' | sha256sum -c -
chmod +x "$dest"
