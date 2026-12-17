package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// serveAgent starts an in-memory SSH agent holding keys, points
// SSH_AUTH_SOCK at it and returns the public keys.
func serveAgent(t *testing.T, keys ...any) []ssh.PublicKey {
	t.Helper()

	keyring := agent.NewKeyring()

	var pubs []ssh.PublicKey

	for _, k := range keys {
		err := keyring.Add(agent.AddedKey{PrivateKey: k})
		if err != nil {
			t.Fatal(err)
		}

		signer, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}

		pubs = append(pubs, signer.PublicKey())
	}

	// t.TempDir paths can be too long for a unix socket.
	dir, err := os.MkdirTemp("", "agent") //nolint:usetesting
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		err := os.RemoveAll(dir)
		if err != nil {
			t.Error(err)
		}
	})

	sock := filepath.Join(dir, "sock")

	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		err := l.Close()
		if err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}

			go func() {
				_ = agent.ServeAgent(keyring, conn)
			}()
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", sock)

	return pubs
}

func authorizedLine(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

func sealToLines(t *testing.T, lines []string) []byte {
	t.Helper()

	recipients, err := parseRecipientLines(lines)
	if err != nil {
		t.Fatal(err)
	}

	extra, err := agentRecipients(lines)
	if err != nil {
		t.Fatal(err)
	}

	sealed, err := sealBundle(bundle{Version: bundleVersion, Hostname: "src"},
		append(recipients, extra...), false)
	if err != nil {
		t.Fatal(err)
	}

	return sealed
}

func TestBundleSSHAgent(t *testing.T) {
	isolatedHome(t)

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	for name, key := range map[string]any{"ed25519": edKey, "rsa": rsaKey} {
		t.Run(name, func(t *testing.T) {
			pubs := serveAgent(t, key)

			sealed := sealToLines(t, []string{authorizedLine(pubs[0])})

			ids, closeAgent, err := defaultIdentities()
			if err != nil {
				t.Fatal(err)
			}

			defer closeAgent()

			got, err := openBundle(sealed, ids)
			if err != nil {
				t.Fatalf("open with agent: %v", err)
			}

			if got.Hostname != "src" {
				t.Errorf("hostname = %q, want src", got.Hostname)
			}
		})
	}
}

// The agent stanza sits next to the standard SSH stanza, so the key file
// still decrypts the bundle.
func TestBundleSSHAgentKeyFileStillWorks(t *testing.T) {
	isolatedHome(t)

	keyPath := writeSSHKey(t, t.TempDir())

	data, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	priv, err := ssh.ParseRawPrivateKey(data)
	if err != nil {
		t.Fatal(err)
	}

	pubs := serveAgent(t, priv)

	sealed := sealToLines(t, []string{authorizedLine(pubs[0])})

	header, err := age.ExtractHeader(strings.NewReader(string(sealed)))
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(header), "\n-> "+agentStanzaType+" ") {
		t.Fatal("bundle has no agent stanza")
	}

	t.Setenv("SSH_AUTH_SOCK", "")

	ids, err := parseIdentityFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	_, err = openBundle(sealed, ids)
	if err != nil {
		t.Fatalf("open with key file: %v", err)
	}
}

func TestBundleSSHAgentWrongKey(t *testing.T) {
	isolatedHome(t)

	_, a, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	_, b, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pubs := serveAgent(t, a)

	sealed := sealToLines(t, []string{authorizedLine(pubs[0])})

	serveAgent(t, b)

	ids, closeAgent, err := defaultIdentities()
	if err != nil {
		t.Fatal(err)
	}

	defer closeAgent()

	_, err = openBundle(sealed, ids)
	if err == nil {
		t.Fatal("expected decryption with another agent key to fail")
	}
}

func TestDefaultRecipientsFromAgent(t *testing.T) {
	isolatedHome(t)

	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	pubs := serveAgent(t, edKey, ecKey)

	lines, err := defaultRecipientLines()
	if err != nil {
		t.Fatal(err)
	}

	// ECDSA signatures are randomised, so that key is left out.
	if len(lines) != 1 || lines[0] != authorizedLine(pubs[0]) {
		t.Fatalf("lines = %q, want only the ed25519 key", lines)
	}
}
