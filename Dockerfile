FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# modernc.org/sqlite is pure Go, so a static binary works.
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trapdoor ./cmd/trapdoor

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/trapdoor /usr/local/bin/trapdoor
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/trapdoor"]
CMD ["serve", "-config", "/etc/trapdoor/trapdoor.yaml"]
