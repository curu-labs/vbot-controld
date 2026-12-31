// Command gen-openapi generates api/openapi.yaml 100% from live Huma v2 route
// definitions and Go non-JSON route declarations. Pass -check in CI to verify
// api/openapi.yaml is up to date.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"os"

	controlhttp "github.com/curu-labs/vbot-controld/control/http"
)

func main() {
	outPath := flag.String("out", "api/openapi.yaml", "path to write generated OpenAPI 3.1 YAML")
	check := flag.Bool("check", false, "verify that -out matches generated output without modifying files")
	flag.Parse()

	generated, err := controlhttp.GenerateOpenAPISpec()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-openapi: %v\n", err)
		os.Exit(1)
	}

	if *check {
		existing, err := os.ReadFile(*outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "gen-openapi -check: read %s: %v\n", *outPath, err)
			os.Exit(1)
		}
		if !bytes.Equal(existing, generated) {
			fmt.Fprintf(os.Stderr, "gen-openapi -check: %s is out of date; run `go run ./cmd/gen-openapi`\n", *outPath)
			os.Exit(1)
		}
		return
	}

	if err := os.WriteFile(*outPath, generated, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "gen-openapi: write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
}
