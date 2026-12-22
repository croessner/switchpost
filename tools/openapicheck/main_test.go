// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const contract = `openapi: 3.1.0
paths:
  /v1/x/{id}:
    get:
      operationId: x
      x-permission: inspect
      parameters:
        - $ref: "#/components/parameters/ID"
      responses:
        "200": {description: ok}
        "404": {description: missing}
components:
  parameters:
    ID: {name: id, in: path, required: true}
  schemas:
    X:
      type: object
      required: [a]
      properties:
        a: {type: string}
        b: {$ref: "#/components/schemas/Y"}
`

// TestCheckFile records a baseline, accepts the unchanged contract and
// refuses both a removed and an unrecorded part.
func TestCheckFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api.yaml")

	if err := os.WriteFile(path, []byte(contract), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := checkFile(path, false); err == nil {
		t.Fatal("a contract without baseline passed")
	}

	if err := checkFile(path, true); err != nil {
		t.Fatal(err)
	}

	if err := checkFile(path, false); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(filepath.Join(dir, "api.surface"))
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"param GET /v1/x/{id} id in=path required=true", "schema X property b type=#/components/schemas/Y", "schema X required a", "response GET /v1/x/{id} 404"} {
		if !strings.Contains(string(b), want+"\n") {
			t.Errorf("baseline lacks %q", want)
		}
	}

	for _, c := range []struct{ old, new, want string }{
		{`        "404": {description: missing}` + "\n", "", "no longer published: response GET /v1/x/{id} 404"},
		{"      required: [a]", "      required: [a, b]", "not in the reviewed baseline: schema X required b"},
		{"in: path, required: true", "in: query, required: true", "no longer published: param GET"},
	} {
		if err := os.WriteFile(path, []byte(strings.Replace(contract, c.old, c.new, 1)), 0o600); err != nil {
			t.Fatal(err)
		}

		if err := checkFile(path, false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("change %q: err = %v, want %q", c.new, err, c.want)
		}
	}
}
