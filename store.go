package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

var errStoreNotFound = errors.New("not found")

func secretsPath() string { return filepath.Join(ttrunConfigDir(), "secrets.yaml") }
func cachePath() string   { return filepath.Join(ttrunConfigDir(), "cache.yaml") }

// storeFilePaths is the canonical list of files whose values are encrypted
// under the keyring's current storage key. ensureCurrentKey re-encrypts each
// of these on rotation.
func storeFilePaths() []string {
	return []string{secretsPath(), cachePath()}
}

// storeFile is the on-disk representation of an encrypted store. The KeyID
// is checked against the keychain entry's id whenever the file is read or
// written so we fail loudly rather than silently producing garbage when the
// keychain has rotated without the file being re-encrypted.
type storeFile struct {
	KeyID  string            `yaml:"key_id,omitempty"`
	Values map[string]string `yaml:"values,omitempty"`
}

// encryptedStore is a flat name → encrypted-value map persisted as a
// storeFile. It loads the file on first access and keeps a copy in memory;
// writes go through to disk atomically.
type encryptedStore struct {
	path  string
	keyFn func() (keyringEntry, error)

	mu     sync.Mutex
	loaded bool
	keyID  string
	values map[string]string
}

func newEncryptedStore(path string, keyFn func() (keyringEntry, error)) *encryptedStore {
	return &encryptedStore{path: path, keyFn: keyFn}
}

func (s *encryptedStore) ensureLoaded() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.loaded {
		return nil
	}

	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.values = map[string]string{}
		s.loaded = true

		return nil
	}

	if err != nil {
		return fmt.Errorf("read %s: %w", s.path, err)
	}

	var f storeFile

	err = yaml.Unmarshal(data, &f)
	if err != nil {
		return fmt.Errorf("parse %s: %w", s.path, err)
	}

	s.keyID = f.KeyID

	if f.Values == nil {
		s.values = map[string]string{}
	} else {
		s.values = f.Values
	}

	s.loaded = true

	return nil
}

func (s *encryptedStore) checkKeyID(entryID string) error {
	if s.keyID == "" || s.keyID == entryID {
		return nil
	}

	return fmt.Errorf("%s was encrypted with key id %q but current key id is %q; "+
		"either restore the matching key or delete the file to start over",
		s.path, s.keyID, entryID)
}

func (s *encryptedStore) get(name string) (string, error) {
	err := s.ensureLoaded()
	if err != nil {
		return "", err
	}

	s.mu.Lock()
	encoded, ok := s.values[name]
	s.mu.Unlock()

	if !ok {
		return "", errStoreNotFound
	}

	entry, err := s.keyFn()
	if err != nil {
		return "", err
	}

	err = s.checkKeyID(entry.ID)
	if err != nil {
		return "", err
	}

	key, err := entry.keyBytes()
	if err != nil {
		return "", err
	}

	return decryptValue(encoded, key)
}

func (s *encryptedStore) put(name, value string) error {
	err := s.ensureLoaded()
	if err != nil {
		return err
	}

	entry, err := s.keyFn()
	if err != nil {
		return err
	}

	err = s.checkKeyID(entry.ID)
	if err != nil {
		return err
	}

	key, err := entry.keyBytes()
	if err != nil {
		return err
	}

	encoded, err := encryptValue(value, key)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.values[name] = encoded
	s.keyID = entry.ID

	return s.persistLocked()
}

// list returns the names matching the given prefix, sorted ascending.
// An empty prefix matches everything.
func (s *encryptedStore) list(prefix string) ([]string, error) {
	err := s.ensureLoaded()
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	var names []string

	for name := range s.values {
		if prefix == "" || strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}

	sort.Strings(names)

	return names, nil
}

func (s *encryptedStore) persistLocked() error {
	out := storeFile{KeyID: s.keyID, Values: s.values}

	return writeStoreFile(s.path, out)
}

func writeStoreFile(path string, f storeFile) error {
	data, err := yaml.Marshal(f)
	if err != nil {
		return fmt.Errorf("marshal %s: %w", path, err)
	}

	dir := filepath.Dir(path)

	err = os.MkdirAll(dir, 0o700)
	if err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}

	tmp := path + ".tmp"

	err = os.WriteFile(tmp, data, 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", tmp, err)
	}

	err = os.Rename(tmp, path)
	if err != nil {
		return fmt.Errorf("rename %s: %w", tmp, err)
	}

	return nil
}

// reencryptStoreFile decrypts every value in path under (oldID, oldKey) and
// re-encrypts them under (newID, newKey), then writes the file back with
// the new key_id stamped at the top. A missing file is treated as a no-op.
// A file whose key_id does not match the supplied old id is rejected.
func reencryptStoreFile(path, oldID string, oldKey [32]byte, newID string, newKey [32]byte) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}

	var f storeFile

	err = yaml.Unmarshal(data, &f)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}

	if f.KeyID != "" && f.KeyID != oldID {
		return fmt.Errorf("file key_id %q does not match expected %q", f.KeyID, oldID)
	}

	out := storeFile{KeyID: newID, Values: map[string]string{}}

	for name, encoded := range f.Values {
		plain, err := decryptValue(encoded, oldKey)
		if err != nil {
			return fmt.Errorf("decrypt %q: %w", name, err)
		}

		reEnc, err := encryptValue(plain, newKey)
		if err != nil {
			return fmt.Errorf("encrypt %q: %w", name, err)
		}

		out.Values[name] = reEnc
	}

	return writeStoreFile(path, out)
}
