# The package registry as a container image.
#
#   docker build -t registry .
#   docker run -d --name registry -p 8090:8090 -v registry-data:/data \
#       -e REGISTRY_ADMIN_KEY=change-me registry
#
# Configuration: mount a registry.yml at /etc/registry/registry.yml (see
# registry.example.yml). Without one the defaults apply, with data in /data and
# the server listening on :8090. With no REGISTRY_ADMIN_KEY the registry runs
# open (no credential needed for anything).

FROM golang:1.25-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X github.com/quantbooklabs/registry/internal/server.Version=${VERSION}" \
      -o /out/registry ./cmd/registry

FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
 && addgroup -S registry && adduser -S -G registry -h /data registry \
 && mkdir -p /data /etc/registry && chown registry:registry /data
COPY --from=build /out/registry /usr/local/bin/registry
COPY registry.example.yml /etc/registry/registry.example.yml
USER registry
ENV REGISTRY_ADMIN_KEY=""
VOLUME ["/data"]
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -q -O /dev/null http://127.0.0.1:8090/healthz || exit 1
# Use /etc/registry/registry.yml when present; otherwise the built-in defaults
# with the data directory on the volume.
ENTRYPOINT ["/bin/sh", "-c", "if [ -f /etc/registry/registry.yml ]; then exec registry serve -config /etc/registry/registry.yml; else printf 'listen: \":8090\"\\ndata_dir: /data\\n' > /tmp/registry.yml; exec registry serve -config /tmp/registry.yml; fi"]
