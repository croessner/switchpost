// Command configref writes docs/configuration-reference.md from the configuration
// schema. The tests of internal/config compare the file with it.
package main

import (
	"bytes"
	"fmt"
	"os"

	"github.com/croessner/switchpost/internal/config"
)

const file = "docs/configuration-reference.md"

func main() {
	var b bytes.Buffer

	if err := config.WriteReference(&b); err != nil {
		fmt.Fprintln(os.Stderr, "configref:", err)
		os.Exit(1)
	}

	if err := os.WriteFile(file, b.Bytes(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "configref:", err)
		os.Exit(1)
	}
}
