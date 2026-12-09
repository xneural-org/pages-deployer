# The build stage runs on the builder's platform and Go cross-compiles for the target platform, so
# multi-platform images build without emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
ARG TARGETOS
ARG TARGETARCH
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w" -o /pages-deployer .

# distroless/static ships the CA certificates the deployer needs to fetch GitHub's OIDC keys. Run
# the container as the user that owns the content directory, e.g. with `user:` in Compose.
FROM gcr.io/distroless/static-debian13
COPY --from=build /pages-deployer /pages-deployer
ENTRYPOINT ["/pages-deployer"]
