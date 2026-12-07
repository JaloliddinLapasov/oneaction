# Builds both scanner-side binaries: the scan worker and the CVE feed sync.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY scanner/go.mod scanner/go.sum ./
RUN go mod download
COPY scanner/ .
RUN CGO_ENABLED=0 go build -o /out/worker ./cmd/worker && \
    CGO_ENABLED=0 go build -o /out/cvesync ./cmd/cvesync

# Minimal, non-root, read-only image: the scanner is isolated from the API.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/worker /worker
COPY --from=build /out/cvesync /cvesync
ENTRYPOINT ["/worker"]
