package main

import (
	"crypto/rand"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// stubKeyFn returns a key provider for tests that yields a fresh, stable
// keyringEntry per invocation of the test (id and bytes are random per test).
func stubKeyFn(t *testing.T) func() (keyringEntry, error) {
	t.Helper()

	var raw [32]byte

	_, err := rand.Read(raw[:])
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}

	id, err := randomID()
	if err != nil {
		t.Fatalf("generate test id: %v", err)
	}

	entry := keyringEntry{
		ID:          id,
		Key:         raw[:],
		RotateAfter: time.Now().Add(time.Hour),
	}

	return func() (keyringEntry, error) {
		return entry, nil
	}
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	var key [32]byte

	_, err := rand.Read(key[:])
	if err != nil {
		t.Fatalf("seed key: %v", err)
	}

	cases := []string{"", "hello world", "multi\nline\nvalue", "lønely 🐘"}

	for _, in := range cases {
		t.Run(in, func(t *testing.T) {
			enc, err := encryptValue(in, key)
			if err != nil {
				t.Fatalf("encrypt: %v", err)
			}

			dec, err := decryptValue(enc, key)
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}

			if dec != in {
				t.Errorf("round-trip = %q, want %q", dec, in)
			}
		})
	}
}

func TestDecryptVersionMismatch(t *testing.T) {
	var key [32]byte

	_, err := decryptValue("v2.notvalidpayload", key)
	if err == nil {
		t.Fatal("expected error for unsupported version")
	}
}

func TestStorePutGetList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.yaml")

	keyFn := stubKeyFn(t)

	s := newEncryptedStore(path, keyFn)

	err := s.put("a/one", "alpha")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	err = s.put("a/two", "beta")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	got, err := s.get("a/one")
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	if got != "alpha" {
		t.Errorf("get = %q, want %q", got, "alpha")
	}

	missing, err := s.get("nope")
	if !errors.Is(err, errStoreNotFound) {
		t.Errorf("expected errStoreNotFound, got %v (value %q)", err, missing)
	}

	names, err := s.list("a/")
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	if len(names) != 2 || names[0] != "a/one" || names[1] != "a/two" {
		t.Errorf("list = %v, want [a/one a/two]", names)
	}
}

func TestStoreSurvivesProcessRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.yaml")

	keyFn := stubKeyFn(t)

	s1 := newEncryptedStore(path, keyFn)

	err := s1.put("hello", "world")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	s2 := newEncryptedStore(path, keyFn)

	got, err := s2.get("hello")
	if err != nil {
		t.Fatalf("get on fresh store: %v", err)
	}

	if got != "world" {
		t.Errorf("get = %q, want %q", got, "world")
	}
}

func TestStoreRejectsForeignKeyID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.yaml")

	original := stubKeyFn(t)

	s1 := newEncryptedStore(path, original)

	err := s1.put("hello", "world")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	other := stubKeyFn(t) // fresh id

	s2 := newEncryptedStore(path, other)

	_, err = s2.get("hello")
	if err == nil {
		t.Fatal("expected key_id mismatch error, got nil")
	}
}

func TestReencryptStoreFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "store.yaml")

	old := stubKeyFn(t)
	oldEntry, _ := old()
	oldKey, _ := oldEntry.keyBytes()

	s := newEncryptedStore(path, old)

	err := s.put("a", "alpha")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	err = s.put("b", "beta")
	if err != nil {
		t.Fatalf("put: %v", err)
	}

	newEntry, err := generateKeyEntry()
	if err != nil {
		t.Fatalf("generate new entry: %v", err)
	}

	newKey, _ := newEntry.keyBytes()

	err = reencryptStoreFile(path, oldEntry.ID, oldKey, newEntry.ID, newKey)
	if err != nil {
		t.Fatalf("reencrypt: %v", err)
	}

	keyFn := func() (keyringEntry, error) { return newEntry, nil }

	s2 := newEncryptedStore(path, keyFn)

	got, err := s2.get("a")
	if err != nil {
		t.Fatalf("get after reencrypt: %v", err)
	}

	if got != "alpha" {
		t.Errorf("got %q, want alpha", got)
	}
}
