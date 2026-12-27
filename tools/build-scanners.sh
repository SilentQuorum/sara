#!/bin/sh
# Builds the scanners in scanner-sources.txt from source, using the Go toolchain of
# the image stage. Each tag is checked against its pinned commit, and dependencies
# are raised to their latest patch and minor releases so the binaries carry fixes.
set -eu
out="$1"
mkdir -p "$out"
while read -r name repo tag commit pkg; do
  case "$name" in ""|\#*) continue ;; esac
  git clone -q --depth 1 --branch "$tag" "https://github.com/$repo.git" "/src/$name"
  test "$(git -C "/src/$name" rev-parse HEAD)" = "$commit"
  (
    cd "/src/$name"
    go get -u ./...
    go mod tidy
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$out/$name" "$pkg"
  )
done < /src/scanner-sources.txt
