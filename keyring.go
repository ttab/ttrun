package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/zalando/go-keyring"
)

// Service and account names used to identify ttrun's storage encryption key
// in the OS keychain. The service name is reverse-DNS qualified with our
// company domain (tt.se) so it doesn't collide with other tools that
// happen to be called "ttrun". Changing these orphans existing entries.
const (
	keyringService = "se.tt.ttrun"
	keyringAccount = "storage-encryption-key"
)

// keyRotationPeriod is how long a freshly minted key is valid before
// ensureCurrentKey will rotate it on the next access.
const keyRotationPeriod = 365 * 24 * time.Hour

var errStorageKeyNotFound = errors.New("storage encryption key not found in keyring")

// keyringEntry is the JSON document persisted in the OS keychain. It carries
// a unique id (also stamped into secrets.yaml/cache.yaml as key_id) and an
// expiry time after which the key is rotated on next use.
type keyringEntry struct {
	ID          string    `json:"id"`
	Key         []byte    `json:"key"`
	RotateAfter time.Time `json:"rotate_after"`
}

func (e keyringEntry) keyBytes() ([32]byte, error) {
	if len(e.Key) != 32 {
		return [32]byte{}, fmt.Errorf("storage key length: got %d, want 32", len(e.Key))
	}

	var k [32]byte

	copy(k[:], e.Key)

	return k, nil
}

func loadKeyEntry() (keyringEntry, error) {
	raw, err := keyring.Get(keyringService, keyringAccount)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return keyringEntry{}, errStorageKeyNotFound
		}

		return keyringEntry{}, fmt.Errorf("read storage key: %w", err)
	}

	var e keyringEntry

	err = json.Unmarshal([]byte(raw), &e)
	if err != nil {
		return keyringEntry{}, fmt.Errorf("decode storage key: %w", err)
	}

	if e.ID == "" {
		return keyringEntry{}, errors.New("storage key entry missing id")
	}

	if len(e.Key) != 32 {
		return keyringEntry{}, fmt.Errorf("storage key length: got %d, want 32", len(e.Key))
	}

	return e, nil
}

func saveKeyEntry(e keyringEntry) error {
	data, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode storage key: %w", err)
	}

	err = keyring.Set(keyringService, keyringAccount, string(data))
	if err != nil {
		return fmt.Errorf("write storage key: %w", err)
	}

	return nil
}

func generateKeyEntry() (keyringEntry, error) {
	var raw [32]byte

	_, err := rand.Read(raw[:])
	if err != nil {
		return keyringEntry{}, fmt.Errorf("generate storage key: %w", err)
	}

	id, err := randomID()
	if err != nil {
		return keyringEntry{}, err
	}

	return keyringEntry{
		ID:          id,
		Key:         raw[:],
		RotateAfter: time.Now().Add(keyRotationPeriod),
	}, nil
}

func randomID() (string, error) {
	var buf [16]byte

	_, err := rand.Read(buf[:])
	if err != nil {
		return "", fmt.Errorf("generate id: %w", err)
	}

	return hex.EncodeToString(buf[:]), nil
}

// ensureCurrentKey returns the active storage key, performing rotation if
// the keychain entry's RotateAfter has passed. On rotation it re-encrypts
// every existing store file under the new key before saving the new
// keychain entry, so a successful return guarantees that on-disk values
// can be decrypted with the returned entry.
func ensureCurrentKey() (keyringEntry, error) {
	entry, err := loadKeyEntry()
	if errors.Is(err, errStorageKeyNotFound) {
		fresh, err := generateKeyEntry()
		if err != nil {
			return keyringEntry{}, err
		}

		err = saveKeyEntry(fresh)
		if err != nil {
			return keyringEntry{}, err
		}

		return fresh, nil
	}

	if err != nil {
		return keyringEntry{}, err
	}

	if time.Now().Before(entry.RotateAfter) {
		return entry, nil
	}

	return rotateKey(entry)
}

func rotateKey(old keyringEntry) (keyringEntry, error) {
	fresh, err := generateKeyEntry()
	if err != nil {
		return keyringEntry{}, err
	}

	oldKey, err := old.keyBytes()
	if err != nil {
		return keyringEntry{}, err
	}

	newKey, err := fresh.keyBytes()
	if err != nil {
		return keyringEntry{}, err
	}

	for _, path := range storeFilePaths() {
		err = reencryptStoreFile(path, old.ID, oldKey, fresh.ID, newKey)
		if err != nil {
			return keyringEntry{}, fmt.Errorf("rotate %s: %w", path, err)
		}
	}

	err = saveKeyEntry(fresh)
	if err != nil {
		return keyringEntry{}, err
	}

	return fresh, nil
}
