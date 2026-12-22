#!/bin/sh
# Qualifies the LMDB files of internal/lmdb against the C library's own
# tools and against Postfix, in a container without network.
set -eu

cd "$(dirname "$0")/../.."

BASE=${BASE_IMAGE:-alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf}
ARCH=$(go env GOARCH)
run=$(mktemp -d)
trap 'rm -rf "$run"' EXIT

CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -tags lmdbqual -o "$run/lmdb.test" ./internal/lmdb

docker build -q --platform "linux/$ARCH" -t switchpost-lmdb-qual - <<DOCKER >/dev/null
FROM $BASE
RUN apk add --no-cache lmdb-tools postfix
DOCKER

docker run --rm --platform "linux/$ARCH" --network none switchpost-lmdb-qual sh -c 'apk list -I 2>/dev/null | grep -E "^(lmdb|postfix)-[0-9]"'
docker run --rm --platform "linux/$ARCH" --network none -v "$run:/t:ro" -w /tmp switchpost-lmdb-qual /t/lmdb.test -test.v -test.run 'Reference|Postmap'
