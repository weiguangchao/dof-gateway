GO            ?= go
GOLANGCI_LINT ?= golangci-lint
DIST          := dist/linux_amd64

.PHONY: all lint fmt test build build-linux clean

all: lint test build

lint:
	$(GOLANGCI_LINT) run ./...

fmt:
	$(GOLANGCI_LINT) fmt ./...

test:
	$(GO) test -race ./...

build:
	$(GO) build -o bin/Gateway ./cmd/gateway

# Static linux/amd64 binary (no glibc or OpenSSL runtime dependencies).
build-linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -trimpath -ldflags='-s -w' \
		-o $(DIST)/Gateway ./cmd/gateway

clean:
	rm -rf bin dist Gateway
