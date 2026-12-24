// Command configref writes docs/configuration-reference.md and the names the Vim
// syntax colors from the configuration schema. The tests of internal/config compare
// both files with it. `configref man FILE VERSION` writes the manual page
// switchpost.yaml(5) instead.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"github.com/croessner/switchpost/internal/config"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "man" {
		write(os.Args[2], func(w io.Writer) error { return config.WriteManual(w, os.Args[3]) })

		return
	}

	write("docs/configuration-reference.md", config.WriteReference)
	write("contrib/vim/autoload/switchpost/schema.vim", config.WriteVim)
}

func write(file string, content func(io.Writer) error) {
	var b bytes.Buffer

	if err := content(&b); err != nil {
		fmt.Fprintln(os.Stderr, "configref:", err)
		os.Exit(1)
	}

	if err := os.WriteFile(file, b.Bytes(), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "configref:", err)
		os.Exit(1)
	}
}
