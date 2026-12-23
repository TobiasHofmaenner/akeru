#!/usr/bin/env bash
# Builds the released binaries of akeructl, with the licences that have to accompany them and the checksums. The same source,
# version and Go release always give the same files, on every machine.
#
# Usage: scripts/build.sh VERSION [DIRECTORY]
set -euo pipefail

version=${1:?usage: scripts/build.sh VERSION [DIRECTORY]}
out=${2:-dist}

mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."

files=(LICENSE THIRD_PARTY_LICENSES)
cp "${files[@]}" "$out"
for platform in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  file=akeructl_${platform/\//_}
  # The settings of the Dockerfile. Without -buildvcs=false the result would depend on the state of the working copy.
  CGO_ENABLED=0 GOOS=${platform%/*} GOARCH=${platform#*/} go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X main.version=$version" -o "$out/$file" ./cmd/akeructl
  files+=("$file")
done

cd "$out"
if command -v sha256sum >/dev/null; then
  sha256sum "${files[@]}" >checksums.txt
else
  shasum -a 256 "${files[@]}" >checksums.txt # macOS
fi
cat checksums.txt
