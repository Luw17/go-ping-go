BINARY := gopinggo
CMD_DIR := ./cmd/gopinggo
VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build build-release run test vet tidy docker-up docker-down docker-logs clean

build:
	go build -trimpath -ldflags="$(LDFLAGS)" -o bin/$(BINARY) $(CMD_DIR)

build-release:
	rm -rf dist
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 $(CMD_DIR)
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 $(CMD_DIR)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-darwin-amd64 $(CMD_DIR)
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64 $(CMD_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/$(BINARY)-windows-amd64.exe $(CMD_DIR)
	cd dist && sha256sum $(BINARY)-* > SHA256SUMS.txt

run:
	go run $(CMD_DIR) serve

vet:
	go vet ./...

test:
	go test -v -race -count=1 ./...

tidy:
	go mod tidy

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f gopinggo

clean:
	rm -rf bin/ dist/
