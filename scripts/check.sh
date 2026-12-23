#!/usr/bin/env bash
# Runs the checks of the CI workflows. The workflows call this script, so both always do the same.
#
# Usage: scripts/check.sh [STEP...]     without a step: all of them
#
# Needs Go, a C compiler (race detector), shellcheck (step workflows) and Docker (step image).
# FUZZTIME sets the duration per fuzz test, 20s by default.
set -euo pipefail
cd "$(dirname "$0")/.."

all=(format vet lint workflows licenses tests fuzz build image manifests vulnerabilities)

# Section 10 of docs/design.md: these packages need at least this coverage in percent.
covered=(masterkey seal state config pki)
minimum=90

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

tool() {
  go tool -modfile=scripts/tools/go.mod "$@"
}

# The tools for the files in deploy/ have a module each.
deploy_tool() {
  go tool -modfile="scripts/tools/$1/go.mod" "$@"
}

format() {
  local files
  files=$(gofmt -s -l cmd internal)
  if [[ -n $files ]]; then
    printf 'not formatted, run gofmt -s -w:\n%s\n' "$files"
    return 1
  fi
}

vet() {
  # Files for the other system would otherwise be compiled for the first time by a release.
  GOOS=linux go vet ./...
  CGO_ENABLED=0 GOOS=darwin go vet ./...
}

lint() {
  tool golangci-lint config verify
  tool golangci-lint run ./...
}

workflows() {
  # actionlint passes the scripts inside the workflows to shellcheck, but says nothing if it is missing.
  shellcheck scripts/*.sh
  tool actionlint
}

licenses() {
  if ! scripts/licenses.sh | diff THIRD_PARTY_LICENSES -; then
    echo "THIRD_PARTY_LICENSES is out of date, run scripts/licenses.sh > THIRD_PARTY_LICENSES"
    return 1
  fi
}

tests() {
  local module package percent failed=0
  module=$(go list -m)
  go test -race -count=3 -cover ./... | tee "$tmp/results"
  for package in "${covered[@]}"; do
    percent=$(awk -v p="$module/internal/$package" \
      '$1 == "ok" && $2 == p { for (i = 3; i < NF; i++) if ($i == "coverage:") print $(i + 1) + 0 }' "$tmp/results")
    if ! awk -v have="${percent:-0}" -v want="$minimum" 'BEGIN { exit have < want }'; then
      echo "internal/$package: coverage ${percent:-0} %, at least $minimum % needed"
      failed=1
    fi
  done
  return "$failed"
}

fuzz() {
  local package name names
  for package in $(go list ./...); do
    names=$(go test -list '^Fuzz' "$package")
    for name in $(grep '^Fuzz' <<<"$names" || true); do
      go test -run='^$' -fuzz="^$name\$" -fuzztime="${FUZZTIME:-20s}" "$package"
    done
  done
}

build() {
  CGO_ENABLED=0 go build -o "$tmp/akeru" ./cmd/akeru
  scripts/build.sh check "$tmp/first"
  # The second build uses another path and an empty cache.
  mkdir "$tmp/copy"
  cp -R go.mod go.sum LICENSE THIRD_PARTY_LICENSES cmd internal scripts "$tmp/copy"
  GOCACHE=$tmp/cache "$tmp/copy/scripts/build.sh" check "$tmp/second" >/dev/null
  cmp "$tmp/first/checksums.txt" "$tmp/second/checksums.txt"
}

image() {
  # One platform after the other works with every builder. Nothing is pushed.
  local platform
  for platform in linux/amd64 linux/arm64; do
    docker buildx build --platform="$platform" --output=type=cacheonly .
  done
}

manifests() {
  # The overlay of the example, and the copy that docs/operations.md describes. Both have to give the same.
  deploy_tool kustomize build deploy/example >"$tmp/example.yaml"
  mkdir "$tmp/overlays"
  cp -R deploy/base "$tmp/overlays/base"
  cp -R deploy/example "$tmp/overlays/akeru"
  deploy_tool kustomize build "$tmp/overlays/akeru" | cmp - "$tmp/example.yaml"
  deploy_tool promtool check rules deploy/alerts/akeru.yaml
  deploy_tool promtool test rules deploy/alerts/akeru_test.yaml
}

vulnerabilities() {
  tool govulncheck ./...
}

if [[ $# -eq 0 ]]; then
  set -- "${all[@]}"
fi
for step in "$@"; do
  if [[ " ${all[*]} " != *" $step "* ]]; then
    echo "unknown step $step, known are: ${all[*]}" >&2
    exit 2
  fi
done
for step in "$@"; do
  echo "==> $step"
  "$step"
done
echo "==> done: $*"
