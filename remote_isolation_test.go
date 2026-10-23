package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// TestClientRemoteHasNoLocalStoreReferences enforces that the --remote
// client code path never touches the local encrypted secrets store, the
// vault cache, or the OS keyring. The whole point of --remote is to run
// ttrun in environments we don't trust; resolved secrets must only ever
// live in process memory on the client side, never on disk.
//
// If you legitimately need one of these symbols in remote.go or
// client_tui.go, think very hard before relaxing this list.
func TestClientRemoteHasNoLocalStoreReferences(t *testing.T) {
	// The local store and the resolution pipeline live in their own
	// packages, so importing either is what touching local secret state
	// takes.
	forbiddenImports := map[string]string{
		"github.com/ttab/ttrun/internal/store": "encrypted store, keychain and AES helpers",
		"github.com/ttab/ttrun/resolve":        "local resolution pipeline",
	}

	// Package main's own helpers that drive the local pipeline.
	forbidden := map[string]string{
		"loadEnvFile":      "local env file load",
		"promptSecret":     "local secret prompt",
		"resolveForRemote": "server-side resolution",
		"runPull":          "vault cache pre-population",
	}

	files := []string{"remote.go", "client_tui.go"}

	fset := token.NewFileSet()

	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}

		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)

			reason, banned := forbiddenImports[path]
			if !banned {
				continue
			}

			pos := fset.Position(imp.Pos())
			t.Errorf("%s:%d imports forbidden package %q (%s); --remote client must not touch local secret state",
				pos.Filename, pos.Line, path, reason)
		}

		ast.Inspect(f, func(n ast.Node) bool {
			ident, ok := n.(*ast.Ident)
			if !ok {
				return true
			}

			reason, banned := forbidden[ident.Name]
			if !banned {
				return true
			}

			pos := fset.Position(ident.Pos())
			t.Errorf("%s:%d references forbidden symbol %q (%s); --remote client must not touch local secret state",
				pos.Filename, pos.Line, ident.Name, reason)

			return true
		})
	}
}
