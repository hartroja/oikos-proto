//go:build !(js && wasm)

package main

import (
	"fmt"
	"os"
)

var version = "v0.1.0-dev"

func main() {
	fmt.Fprintf(os.Stderr, "oikos-web %s is a WebAssembly PWA client.\n", version)
	fmt.Fprintf(os.Stderr, "Build with: GOOS=js GOARCH=wasm CGO_ENABLED=0 go build -o dist/oikos-web.wasm ./cmd/oikos-web\n")
	os.Exit(1)
}
