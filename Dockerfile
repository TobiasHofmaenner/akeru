# Image of the akeru server. It contains the static binary and the licences, nothing else.
# Build: docker buildx build --platform linux/amd64,linux/arm64 --build-arg VERSION=... --build-arg REVISION=... .

# Compiles on the platform of the builder for the target platform, so that no emulation is needed.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
# Only the pinned toolchain of this image, never a download.
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS TARGETARCH VERSION=dev
RUN GOOS=$TARGETOS GOARCH=$TARGETARCH go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X main.version=$VERSION" -o /akeru ./cmd/akeru

FROM scratch
ARG VERSION=dev REVISION=unknown
LABEL org.opencontainers.image.title="akeru" \
      org.opencontainers.image.description="Network key service for Talos Linux disk encryption" \
      org.opencontainers.image.source="https://github.com/TobiasHofmaenner/akeru" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.revision="$REVISION"
COPY LICENSE THIRD_PARTY_LICENSES /
COPY --from=build /akeru /akeru
USER 65532:65532
ENTRYPOINT ["/akeru"]
