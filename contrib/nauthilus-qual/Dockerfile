# M3.1 WP-6: a Nauthilus server built from a source export (git archive)
# of a pinned revision, offline from its vendor directory. Only for the
# isolated qualification network of run.sh; never a production image.
# Pinned by index digest (2026-12-19).
ARG GO_IMAGE=golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
ARG RUN_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY . .
# The upstream Dockerfile builds with the same experiment.
ENV CGO_ENABLED=0 GOFLAGS=-mod=vendor GOTOOLCHAIN=local GOPROXY=off GOEXPERIMENT=runtimesecret
RUN cd server && go build -trimpath -tags netgo -o /nauthilus .

FROM ${RUN_IMAGE}
# Nauthilus reads its language bundles relative to the working directory,
# as in the upstream image.
WORKDIR /usr/app
COPY --from=build /nauthilus /usr/app/nauthilus
COPY --from=build /src/server/resources /usr/app/server/resources/
# The identity provider's login pages, as in the upstream image.
COPY --from=build /src/static /usr/app/static/
USER 65534:65534
ENTRYPOINT ["/usr/app/nauthilus"]
