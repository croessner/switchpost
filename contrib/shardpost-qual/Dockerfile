# M4.1 WP-2: build and test environment for make shardpost-qual. ShardPost's
# LMTP front-end links librados through go-ceph, so its qualification
# server needs the Ceph 20 (Tentacle) development libraries, as ShardPost's
# own Dockerfile.lint uses them. The image is built once with network; the
# build of the server and the tests then run without network.
FROM quay.io/ceph/ceph:v20.2.4-20260818@sha256:6bb1c8a42fbc0bf87938946990b65174466997bc11c31eb5a323225a779fd8f9
RUN dnf -y install centos-release-ceph-tentacle \
 && dnf -y install librados-devel gcc \
 && dnf clean all && rm -rf /var/cache/dnf
COPY --from=golang:1.27.5-trixie@sha256:0927a69e8e51ee2a7c8a9eebd81faf0dc9b363f3192a7e84f8c9b41635565f3c /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH
