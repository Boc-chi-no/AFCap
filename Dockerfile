# ---------------------------------------------------------------------------
# Stage 1: Build
# ---------------------------------------------------------------------------
FROM golang:1.25-alpine AS builder

RUN apk add --no-cache git

WORKDIR /build
COPY . .

RUN go install github.com/rakyll/statik@latest \
    && go generate \
    && go build -o afcap .

# ---------------------------------------------------------------------------
# Stage 2: Runtime
# ---------------------------------------------------------------------------
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata bash

WORKDIR /app

# Binary from builder
COPY --from=builder /build/afcap .

# Default config template (entrypoint copies to app.ini on first run)
COPY static/resources/app.ini ./app.ini.default

# Startup script
COPY entrypoint.sh .
RUN chmod +x ./entrypoint.sh

# Create directories the app may need
RUN mkdir -p ./logs ./db-data ./static/ui

EXPOSE 3322

ENTRYPOINT ["./entrypoint.sh"]
