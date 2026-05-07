package main

import (
	"go/ast"
	"go/parser"
	"go/token"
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
	forbidden := map[string]string{
		"encryptedStore":         "encrypted store type",
		"newEncryptedStore":      "encrypted store constructor",
		"secretsPath":            "path to local secrets.yaml",
		"cachePath":              "path to vault cache.yaml",
		"keyProvider":            "lazy keychain key fetcher",
		"ensureCurrentKey":       "keychain key load/rotate",
		"loadKeyEntry":           "keychain read",
		"saveKeyEntry":           "keychain write",
		"generateKeyEntry":       "keychain key generation",
		"loadOrCreateStorageKey": "keychain bootstrap",
		"encryptValue":           "AES encrypt",
		"decryptValue":           "AES decrypt",
		"newResolver":            "local resolver constructor",
		"resolveSecrets":         "local resolve pipeline",
		"loadEffectiveConfig":    "profile + config merge (server-side concern)",
		"reencryptStoreFile":     "rotation helper",
		"vaultCacheKey":          "cache.yaml key derivation",
		"vaultGet":               "direct vault CLI invocation",
		"runPull":                "vault cache pre-population",
	}

	files := []string{"remote.go", "client_tui.go"}

	fset := token.NewFileSet()

	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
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
