# Both base images are pinned by digest, so a tag that is moved cannot change the build. Dependabot
# updates the digests together with the tags.
#
# The build stage runs on the builder's platform and Go cross-compiles for the target platform, so
# multi-platform images build without emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /pages-deployer .

# distroless/static ships the CA certificates the deployer needs to fetch GitHub's OIDC keys. The
# nonroot variant keeps the deployer from running as root when no user is configured. Run the
# container as the user that owns the content directory, e.g. with `user:` in Compose.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /pages-deployer /pages-deployer
ENTRYPOINT ["/pages-deployer"]
