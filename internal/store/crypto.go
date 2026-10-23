package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const cryptoVersion = "v1"

// encryptValue encrypts plaintext under key with AES-256-GCM and returns a
// versioned, URL-safe-base64-encoded string of the form "v1.<payload>" where
// payload is nonce||ciphertext.
func encryptValue(plaintext string, key [32]byte) (string, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())

	_, err = io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}

	sealed := gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	return cryptoVersion + "." + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// decryptValue is the inverse of encryptValue. It rejects payloads with
// unrecognised version prefixes so future formats can be introduced safely.
func decryptValue(encoded string, key [32]byte) (string, error) {
	version, payload, ok := strings.Cut(encoded, ".")
	if !ok {
		return "", errors.New("invalid encrypted payload: missing version prefix")
	}

	if version != cryptoVersion {
		return "", fmt.Errorf("unsupported encrypted payload version %q", version)
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create GCM: %w", err)
	}

	sealed, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("decode encrypted payload: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(sealed) < nonceSize {
		return "", errors.New("encrypted payload too short")
	}

	nonce, ciphertext := sealed[:nonceSize], sealed[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}

	return string(plaintext), nil
}
