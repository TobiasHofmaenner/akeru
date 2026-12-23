#!/usr/bin/env bash
# Prints the licences of everything that the binaries and the image contain. The licences require that they are passed on
# together with a binary.
#
# Usage: scripts/licenses.sh > THIRD_PARTY_LICENSES
set -euo pipefail
cd "$(dirname "$0")/.."

modules() {
  local system
  for system in linux darwin; do
    GOOS=$system CGO_ENABLED=0 go list -deps \
      -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/...
  done | LC_ALL=C sort -u
}

# print TITLE SOURCE DIRECTORY
print() {
  local file found=
  printf '%s\n%s\nSource: %s\n%s\n\n' "$line" "$1" "$2" "$line"
  for file in "$3"/{LICENSE,LICENCE,COPYING,NOTICE,PATENTS}*; do
    if [[ -f $file ]]; then
      found=yes
      printf -- '--- %s ---\n\n' "${file##*/}"
      cat "$file"
      printf '\n'
    fi
  done
  if [[ -z $found ]]; then
    echo "$1 has no licence file" >&2
    return 1
  fi
}

line=$(printf '=%.0s' {1..80})
list=$(modules)

cat <<END
The programs akeru and akeructl contain the software below. Akeru itself has the licence in the file LICENSE.
Created by scripts/licenses.sh.

END

# Not every installation of Go contains the file with its licence. The project publishes these modules under the same one.
print "Go standard library and runtime" "https://go.dev/dl/" "$(awk '$1 == "golang.org/x/sys" { print $3 }' <<<"$list")"
while read -r module version directory; do
  print "$module $version" "https://proxy.golang.org/$module/@v/$version.zip" "$directory"
done <<<"$list"
