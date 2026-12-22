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
        "200":
          description: ok
          content:
            application/json:
              schema: {$ref: "#/components/schemas/X"}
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
        c: {type: array, items: {$ref: "#/components/schemas/Y"}}
        description: {type: string}
    Y: {type: string, enum: [p, q]}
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

	for _, want := range []string{
		"components.parameters.ID.in=path",
		"components.schemas.X.properties.b.$ref=#/components/schemas/Y",
		"components.schemas.X.required[]=a",
		"paths./v1/x/{id}.get.responses.404",
		"paths./v1/x/{id}.get.parameters[#/components/parameters/ID].$ref=#/components/parameters/ID",
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("baseline lacks %q", want)
		}
	}

	for _, c := range []struct{ old, new, want string }{
		{`        "404": {description: missing}` + "\n", "", "no longer published: paths./v1/x/{id}.get.responses.404"},
		{"      required: [a]", "      required: [a, b]", "not in the reviewed baseline: components.schemas.X.required[]=b"},
		{"in: path, required: true", "in: query, required: true", "no longer published: components.parameters.ID.in=path"},
		{`schema: {$ref: "#/components/schemas/X"}`, `schema: {$ref: "#/components/schemas/Y"}`, "no longer published: paths./v1/x/{id}.get.responses.200.content.application/json.schema.$ref=#/components/schemas/X"},
		{`items: {$ref: "#/components/schemas/Y"}`, `items: {$ref: "#/components/schemas/X"}`, "components.schemas.X.properties.c.items.$ref=#/components/schemas/Y"},
		{"enum: [p, q]", "enum: [p]", "no longer published: components.schemas.Y.enum[]=q"},
		{"      description: ok\n", "      description: changed text\n", ""},
		// A property named like a documentation keyword is payload.
		{"        description: {type: string}", "        description: {type: integer}", "no longer published: components.schemas.X.properties.description.type=string"},
		// Every reference must resolve within the document.
		{`- $ref: "#/components/parameters/ID"`, `- $ref: "#/components/parameters/Missing"`, `unresolved reference "#/components/parameters/Missing"`},
		{`- $ref: "#/components/parameters/ID"`, `- $ref: "other.yaml#/ID"`, `unsupported reference "other.yaml#/ID"`},
	} {
		if err := os.WriteFile(path, []byte(strings.Replace(contract, c.old, c.new, 1)), 0o600); err != nil {
			t.Fatal(err)
		}

		err := checkFile(path, false)
		if c.want == "" {
			if err != nil {
				t.Errorf("descriptive change %q failed: %v", c.new, err)
			}

			continue
		}

		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("change %q: err = %v, want %q", c.new, err, c.want)
		}
	}
}
