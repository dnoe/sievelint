FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/sievelint ./cmd/sievelint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/sievelint"
LABEL org.opencontainers.image.description="Zero-float webhook filter AST validator, JSONPath evaluator, route tester & MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/sievelint"
COPY --from=builder /out/sievelint /usr/local/bin/sievelint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/sievelint", "mcp"]
