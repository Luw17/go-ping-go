# syntax=docker/dockerfile:1

FROM golang:1.25-alpine AS builder

ARG VERSION=dev

WORKDIR /src

RUN apk add --no-cache ca-certificates tzdata

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/gopinggo ./cmd/gopinggo

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -H -u 10001 gopinggo

COPY --from=builder /out/gopinggo /usr/local/bin/gopinggo

USER gopinggo

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/gopinggo"]
CMD ["serve"]
