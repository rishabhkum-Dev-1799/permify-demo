FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
COPY . .
# `go mod tidy` resolves go.sum on first build; commit go.sum afterwards
# (run `make go-deps` locally) and this becomes a cache-friendly no-op.
RUN go mod tidy && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/server ./cmd/server && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/bootstrap ./cmd/bootstrap

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/server /usr/local/bin/server
COPY --from=build /out/bootstrap /usr/local/bin/bootstrap
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/server"]
