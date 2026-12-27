#!/bin/sh
# Builds the scanners in scanner-sources.txt from source, using the Go toolchain of
# the image stage. Each tag is checked against its pinned commit. Only the modules
# that carry known vulnerabilities are raised, and only where a scanner uses them,
# so the rest of each dependency graph stays as the project tested it.
set -eu
out="$1"
mkdir -p "$out"
RAISE="golang.org/x/net golang.org/x/text golang.org/x/crypto golang.org/x/mod
google.golang.org/grpc github.com/klauspost/compress github.com/go-jose/go-jose/v4
github.com/getkin/kin-openapi github.com/go-git/go-git/v5 github.com/valyala/fasthttp
github.com/sirupsen/logrus"
while read -r name repo tag commit pkg; do
  case "$name" in ""|\#*) continue ;; esac
  git clone -q --depth 1 --branch "$tag" "https://github.com/$repo.git" "/src/$name"
  test "$(git -C "/src/$name" rev-parse HEAD)" = "$commit"
  (
    cd "/src/$name"
    for mod in $RAISE; do
      if go list -m "$mod" >/dev/null 2>&1; then go get "$mod@latest"; fi
    done
    go mod tidy
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "$out/$name" "$pkg"
  )
done < /src/scanner-sources.txt
