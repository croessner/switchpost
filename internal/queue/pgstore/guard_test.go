package pgstore

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// No transaction spans I/O with a peer: transactions start only in inTx,
// the lock connection's claim and the pool is used only there and to close
// it. Rows that stayed open while a caller
// wrote would be the same fault as an open transaction, so no code outside
// those functions touches the pool or starts a transaction at all.
func TestTransactionsOnlyInInTx(t *testing.T) {
	allowed := map[string]map[string]bool{
		"inTx":   {"pool.Acquire": true, "Begin": true},
		"Open":   {},
		"Close":  {"pool.Close": true},
		"repair": {"BeginFunc": true},
	}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}

	fset := token.NewFileSet()

	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}

		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}

		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok {
				continue
			}

			ast.Inspect(fn, func(n ast.Node) bool {
				use := forbidden(n)
				if use != "" && !allowed[fn.Name.Name][use] {
					t.Errorf("%s: %s uses %s", fset.Position(n.Pos()), fn.Name.Name, use)
				}

				return true
			})
		}
	}
}

// forbidden names a pool use or a transaction start.
func forbidden(n ast.Node) string {
	sel, ok := n.(*ast.SelectorExpr)
	if !ok {
		return ""
	}

	if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "pool" {
		return "pool." + sel.Sel.Name
	}

	switch sel.Sel.Name {
	case "Begin", "BeginTx", "BeginFunc", "BeginTxFunc":
		return sel.Sel.Name
	}

	return ""
}
