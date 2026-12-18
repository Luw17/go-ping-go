BINARY := gopinggo
CMD_DIR := ./cmd/gopinggo

.PHONY: build run test tidy docker-up docker-down docker-logs clean

build:
	go build -o bin/$(BINARY) $(CMD_DIR)

run:
	go run $(CMD_DIR) serve

test:
	go test -v -race ./...

tidy:
	go mod tidy

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f gopinggo

clean:
	rm -rf bin/
