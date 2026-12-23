#!/bin/sh
# Qualifies the map files of internal/lmdb and internal/cdb against the tools of
# their C libraries and against Postfix, in containers without network.
set -eu

cd "$(dirname "$0")/../.."

BASE=${BASE_IMAGE:-alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf}
# Alpine has no Postfix with cdb tables.
CDB_BASE=${CDB_BASE_IMAGE:-debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979}
ARCH=$(go env GOARCH)
run=$(mktemp -d)
trap 'rm -rf "$run"' EXIT

for p in lmdb cdb; do
	CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -tags lmdbqual -o "$run/$p.test" "./internal/$p"
done

docker build -q --platform "linux/$ARCH" -t switchpost-lmdb-qual - <<DOCKER >/dev/null
FROM $BASE
RUN apk add --no-cache lmdb-tools postfix
DOCKER

docker build -q --platform "linux/$ARCH" -t switchpost-cdb-qual - <<DOCKER >/dev/null
FROM $CDB_BASE
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tinycdb postfix postfix-cdb && : > /etc/postfix/main.cf
DOCKER

docker run --rm --platform "linux/$ARCH" --network none switchpost-lmdb-qual sh -c 'apk list -I 2>/dev/null | grep -E "^(lmdb|postfix)-[0-9]"'
docker run --rm --platform "linux/$ARCH" --network none -v "$run:/t:ro" -w /tmp switchpost-lmdb-qual /t/lmdb.test -test.v -test.run 'Reference|Postmap'
docker run --rm --platform "linux/$ARCH" --network none switchpost-cdb-qual sh -c 'dpkg-query -W tinycdb postfix-cdb'
docker run --rm --platform "linux/$ARCH" --network none -v "$run:/t:ro" -w /tmp switchpost-cdb-qual /t/cdb.test -test.v -test.run 'Reference|Postmap'
