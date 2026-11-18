package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/ttab/ttrun/internal/store"
	"github.com/ttab/ttrun/resolve"
	"golang.org/x/crypto/ssh"
)

// testKeyFn returns a fixed in-memory storage key so tests never touch the
// OS keychain.
func testKeyFn(t *testing.T) store.KeyFunc {
	t.Helper()

	key := make([]byte, 32)

	_, err := rand.Read(key)
	if err != nil {
		t.Fatal(err)
	}

	entry := store.KeyEntry{ID: "test-key", Key: key, RotateAfter: time.Now().Add(time.Hour)}

	return func() (store.KeyEntry, error) { return entry, nil }
}

// isolatedHome points every ttrun path at a fresh temporary directory.
func isolatedHome(t *testing.T) {
	t.Helper()

	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

// writeSSHKey writes an unencrypted ed25519 key pair and returns the
// private key path; the public key is at path+".pub".
func writeSSHKey(t *testing.T, dir string) string {
	t.Helper()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	block, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "id_ed25519")

	err = os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(sshPub), 0o644)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func seedSetup(t *testing.T, keyFn store.KeyFunc) {
	t.Helper()

	err := resolve.SaveConfig(resolve.Config{
		DefaultVaultAddr: "https://vault.example",
		Cache:            true,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = resolve.SaveProfiles(map[string]resolve.Profile{
		"stage": {
			Config: resolve.ProfileConfig{
				VaultAddr:    "https://stage.vault.example",
				APIEndpoints: map[string]string{"repository": "http://localhost:1080"},
			},
			Variables: map[string]string{"customer": "000"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	secrets := store.New(store.SecretsPath(), keyFn)

	for name, v := range map[string]string{
		"external/gemini_api_key": "gem-secret",
		"external/deepl_api_key":  "deepl-secret",
	} {
		err := secrets.Put(name, v)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestBundleRoundTripSSH(t *testing.T) {
	keyDir := t.TempDir()
	keyPath := writeSSHKey(t, keyDir)

	// Source machine.
	isolatedHome(t)

	srcKey := testKeyFn(t)
	seedSetup(t, srcKey)

	b, err := collectBundle(srcKey)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	recipients, err := parseRecipients(nil, []string{keyPath + ".pub"})
	if err != nil {
		t.Fatalf("recipients: %v", err)
	}

	for _, armored := range []bool{false, true} {
		sealed, err := sealBundle(b, recipients, armored)
		if err != nil {
			t.Fatalf("seal (armor=%v): %v", armored, err)
		}

		// Destination machine: empty setup, different storage key.
		isolatedHome(t)

		dstKey := testKeyFn(t)

		data, err := dearmor(sealed)
		if err != nil {
			t.Fatalf("dearmor: %v", err)
		}

		scrypt, err := isPassphraseEncrypted(data)
		if err != nil || scrypt {
			t.Fatalf("isPassphraseEncrypted = %v, %v; want false, nil", scrypt, err)
		}

		ids, err := parseIdentityFile(keyPath)
		if err != nil {
			t.Fatalf("identity: %v", err)
		}

		got, err := openBundle(data, ids)
		if err != nil {
			t.Fatalf("open: %v", err)
		}

		plan, err := planImport(got, dstKey, false)
		if err != nil {
			t.Fatalf("plan: %v", err)
		}

		if len(plan.conflicts()) != 0 {
			t.Fatalf("unexpected conflicts: %v", plan.conflicts())
		}

		err = applyImport(plan, dstKey)
		if err != nil {
			t.Fatalf("apply: %v", err)
		}

		v, err := store.New(store.SecretsPath(), dstKey).Get("external/gemini_api_key")
		if err != nil || v != "gem-secret" {
			t.Errorf("secret = %q, %v; want gem-secret", v, err)
		}

		profiles, err := resolve.LoadProfiles()
		if err != nil {
			t.Fatal(err)
		}

		if !profileEqual(profiles["stage"], b.Profiles["stage"]) {
			t.Errorf("profile stage = %+v, want %+v", profiles["stage"], b.Profiles["stage"])
		}

		cfg, err := resolve.LoadConfig()
		if err != nil {
			t.Fatal(err)
		}

		if cfg.DefaultVaultAddr != "https://vault.example" || !cfg.Cache {
			t.Errorf("config = %+v", cfg)
		}

		// A second import is a no-op.
		plan, err = planImport(got, dstKey, false)
		if err != nil {
			t.Fatal(err)
		}

		if len(plan.changes) != 0 {
			t.Errorf("re-import changes = %v, want none", plan.changes)
		}
	}
}

func TestBundleWrongKeyFails(t *testing.T) {
	isolatedHome(t)

	keyPath := writeSSHKey(t, t.TempDir())
	otherPath := writeSSHKey(t, t.TempDir())

	recipients, err := parseRecipients(nil, []string{keyPath + ".pub"})
	if err != nil {
		t.Fatal(err)
	}

	sealed, err := sealBundle(bundle{Version: bundleVersion}, recipients, false)
	if err != nil {
		t.Fatal(err)
	}

	ids, err := parseIdentityFile(otherPath)
	if err != nil {
		t.Fatal(err)
	}

	_, err = openBundle(sealed, ids)
	if err == nil {
		t.Fatal("expected decryption with the wrong key to fail")
	}
}

func TestBundlePassphrase(t *testing.T) {
	r, err := age.NewScryptRecipient("hunter2")
	if err != nil {
		t.Fatal(err)
	}

	r.SetWorkFactor(10)

	sealed, err := sealBundle(bundle{Version: bundleVersion, Secrets: map[string]string{"a": "b"}},
		[]age.Recipient{r}, true)
	if err != nil {
		t.Fatal(err)
	}

	data, err := dearmor(sealed)
	if err != nil {
		t.Fatal(err)
	}

	scrypt, err := isPassphraseEncrypted(data)
	if err != nil || !scrypt {
		t.Fatalf("isPassphraseEncrypted = %v, %v; want true, nil", scrypt, err)
	}

	id, err := age.NewScryptIdentity("hunter2")
	if err != nil {
		t.Fatal(err)
	}

	b, err := openBundle(data, []age.Identity{id})
	if err != nil {
		t.Fatalf("open: %v", err)
	}

	if b.Secrets["a"] != "b" {
		t.Errorf("secrets = %v", b.Secrets)
	}
}

func TestPlanImportConflicts(t *testing.T) {
	isolatedHome(t)

	keyFn := testKeyFn(t)
	seedSetup(t, keyFn)

	b := bundle{
		Version: bundleVersion,
		Config: resolve.Config{
			DefaultVaultAddr: "https://other.vault.example", // conflicts
			Remote:           "server:22022",                // new
		},
		Profiles: map[string]resolve.Profile{
			"stage": {Variables: map[string]string{"customer": "999"}}, // conflicts
			"prod":  {Variables: map[string]string{"customer": "001"}}, // new
		},
		Secrets: map[string]string{
			"external/gemini_api_key": "gem-secret", // unchanged
			"external/deepl_api_key":  "rotated",    // conflicts
			"external/new":            "fresh",      // new
		},
	}

	plan, err := planImport(b, keyFn, false)
	if err != nil {
		t.Fatal(err)
	}

	var gotConflicts []string
	for _, c := range plan.conflicts() {
		gotConflicts = append(gotConflicts, c.String())
	}

	assertSliceEq(t, "conflicts", gotConflicts, []string{
		"secret external/deepl_api_key",
		"profile stage",
		"config default-vault-addr",
	})

	if plan.unchanged != 1 {
		t.Errorf("unchanged = %d, want 1", plan.unchanged)
	}

	// Without overwrite the plan keeps local values for conflicts.
	if _, ok := plan.secrets["external/deepl_api_key"]; ok {
		t.Error("conflicting secret should not be written without overwrite")
	}

	if plan.config.DefaultVaultAddr != "https://vault.example" {
		t.Errorf("config kept = %q", plan.config.DefaultVaultAddr)
	}

	// With overwrite, the bundle wins.
	plan, err = planImport(b, keyFn, true)
	if err != nil {
		t.Fatal(err)
	}

	err = applyImport(plan, keyFn)
	if err != nil {
		t.Fatal(err)
	}

	v, err := store.New(store.SecretsPath(), keyFn).Get("external/deepl_api_key")
	if err != nil || v != "rotated" {
		t.Errorf("deepl = %q, %v; want rotated", v, err)
	}

	cfg, err := resolve.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}

	if cfg.DefaultVaultAddr != "https://other.vault.example" || cfg.Remote != "server:22022" || !cfg.Cache {
		t.Errorf("config = %+v", cfg)
	}

	profiles, err := resolve.LoadProfiles()
	if err != nil {
		t.Fatal(err)
	}

	if profiles["stage"].Variables["customer"] != "999" || profiles["prod"].Variables["customer"] != "001" {
		t.Errorf("profiles = %+v", profiles)
	}
}

func TestDefaultSSHKey(t *testing.T) {
	isolatedHome(t)

	if _, ok := defaultSSHKey(".pub"); ok {
		t.Fatal("expected no default key in an empty home")
	}

	sshDir := filepath.Join(os.Getenv("HOME"), ".ssh")

	err := os.MkdirAll(sshDir, 0o700)
	if err != nil {
		t.Fatal(err)
	}

	want := writeSSHKey(t, sshDir)

	got, ok := defaultSSHKey("")
	if !ok || got != want {
		t.Errorf("defaultSSHKey = %q, %v; want %q", got, ok, want)
	}

	got, ok = defaultSSHKey(".pub")
	if !ok || got != want+".pub" {
		t.Errorf("defaultSSHKey(.pub) = %q, %v; want %q", got, ok, want+".pub")
	}
}
