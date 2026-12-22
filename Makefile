VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo v0.1.0-dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
GOROOT_PATH := $(shell go env GOROOT)
WASM_EXEC := $(if $(wildcard $(GOROOT_PATH)/lib/wasm/wasm_exec.js),$(GOROOT_PATH)/lib/wasm/wasm_exec.js,$(GOROOT_PATH)/misc/wasm/wasm_exec.js)

.PHONY: all tidy vet test test-pure test-race dist build-pi build-server-amd64 build-android build-linux build-relay-arm64 build-relay-amd64 build-wasm wasm-exec docker-build clean verify

all: verify dist

tidy:
	go mod tidy

vet:
	CGO_ENABLED=0 go vet ./...
	GOOS=js GOARCH=wasm CGO_ENABLED=0 go vet ./cmd/oikos-web

test-pure:
	CGO_ENABLED=0 go test -v ./...

test-race:
	go test -race -v ./...

test: test-pure test-race

dist: build-pi build-server-amd64 build-android build-linux build-relay-arm64 build-relay-amd64 build-wasm wasm-exec
	@mkdir -p dist
	cp cmd/oikos-web/pwa/index.html dist/index.html
	cp cmd/oikos-web/pwa/manifest.json dist/manifest.json
	cp cmd/oikos-web/pwa/sw.js dist/sw.js

build-pi:
	@mkdir -p dist
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikosd-linux-arm64 ./cmd/oikosd

build-server-amd64:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikosd-linux-amd64 ./cmd/oikosd

build-android:
	@mkdir -p dist
	GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikosctl-android-arm64 ./cmd/oikosctl

build-linux:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikosctl-linux-amd64 ./cmd/oikosctl

build-relay-arm64:
	@mkdir -p dist
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikos-relay-linux-arm64 ./cmd/oikos-relay

build-relay-amd64:
	@mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikos-relay-linux-amd64 ./cmd/oikos-relay

build-wasm:
	@mkdir -p dist
	GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o dist/oikos-web.wasm ./cmd/oikos-web

wasm-exec:
	@mkdir -p dist
	cp "$(WASM_EXEC)" dist/wasm_exec.js

docker-build:
	docker build --target oikosd -t oikosd:$(VERSION) .
	docker build --target oikos-relay -t oikos-relay:$(VERSION) .

verify: tidy vet test dist

clean:
	rm -rf dist
