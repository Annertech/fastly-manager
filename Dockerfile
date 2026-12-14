# Web/server mode of Fastly Manager (the desktop app is built with `wails build`).
FROM golang:1.26-alpine AS build
ENV GOTOOLCHAIN=local
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X fastly-snippet-ui/backend.Version=${VERSION}" -o /out/fastman ./cmd/server \
 && mkdir -p /out/data

# distroless/static ships CA certificates and runs as an unprivileged user (uid 65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/fastman /fastman
COPY --from=build --chown=65532:65532 /out/data /data
ENV LISTEN=0.0.0.0:8080 DATA_DIR=/data
VOLUME /data
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/fastman"]
