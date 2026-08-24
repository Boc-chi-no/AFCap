# ---------------------------------------------------------------------------
# Stage 1: Build
# ---------------------------------------------------------------------------
FROM golang:1.25.12-alpine3.23@sha256:cc985ef6f9c3bf9ece7488129c9abe0a150388ccdfa428d886fc709dca0b230a AS builder

RUN apk add --no-cache git

WORKDIR /build
COPY . .

RUN go install github.com/rakyll/statik@v0.1.8 \
    && go generate \
    && go build -o afcap .

# ---------------------------------------------------------------------------
# Stage 2: Runtime
# ---------------------------------------------------------------------------
FROM alpine:3.21.7@sha256:48b0309ca019d89d40f670aa1bc06e426dc0931948452e8491e3d65087abc07d

ARG AFCAP_UID=1000
ARG AFCAP_GID=1000

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -S -g "${AFCAP_GID}" afcap \
    && adduser -S -D -H -u "${AFCAP_UID}" -G afcap afcap

WORKDIR /app

# Binary from builder
COPY --from=builder --chown=afcap:afcap /build/afcap .

# Default config template (entrypoint copies to app.ini on first run)
COPY --chown=afcap:afcap static/resources/app.ini ./app.ini.default

# Startup script
COPY --chown=afcap:afcap entrypoint.sh .
RUN chmod +x ./entrypoint.sh

# Create directories the app may need
RUN mkdir -p ./logs ./db-data ./static/ui \
    && chown -R afcap:afcap /app

USER afcap

EXPOSE 3322

ENTRYPOINT ["./entrypoint.sh"]
