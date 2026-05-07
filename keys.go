package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

func ttrunConfigDir() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		dir = filepath.Join(os.Getenv("HOME"), ".config")
	}

	return filepath.Join(dir, "ttrun")
}

func hostKeyPath() string       { return filepath.Join(ttrunConfigDir(), "host_ed25519") }
func clientKeyPath() string     { return filepath.Join(ttrunConfigDir(), "client_ed25519") }
func authorizedKeysPath() string { return filepath.Join(ttrunConfigDir(), "authorized_keys") }
func knownHostsPath() string    { return filepath.Join(ttrunConfigDir(), "known_hosts") }

// loadOrCreateEd25519 returns a signer for the ed25519 private key at path.
// If the key does not exist it is generated, written to disk in OpenSSH
// format, and the matching public key is written to <path>.pub in
// authorized_keys format with the given comment.
func loadOrCreateEd25519(path, comment string) (ssh.Signer, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("parse private key %s: %w", path, err)
		}

		return signer, nil
	}

	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read private key %s: %w", path, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	block, err := ssh.MarshalPrivateKey(priv, comment)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}

	err = os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return nil, fmt.Errorf("create config dir: %w", err)
	}

	err = os.WriteFile(path, pem.EncodeToMemory(block), 0o600)
	if err != nil {
		return nil, fmt.Errorf("write private key %s: %w", path, err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("derive public key: %w", err)
	}

	pubLine := append(bytes.TrimRight(ssh.MarshalAuthorizedKey(sshPub), "\n"), ' ')
	pubLine = append(pubLine, []byte(comment)...)
	pubLine = append(pubLine, '\n')

	err = os.WriteFile(path+".pub", pubLine, 0o644)
	if err != nil {
		return nil, fmt.Errorf("write public key %s.pub: %w", path, err)
	}

	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, fmt.Errorf("build signer: %w", err)
	}

	return signer, nil
}

func keyFingerprint(key ssh.PublicKey) string {
	return ssh.FingerprintSHA256(key)
}

// localHostname returns the host's name (or "unknown" if unavailable),
// sanitised to characters safe for inclusion in an SSH version string.
func localHostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "unknown"
	}

	return sanitiseHostname(h)
}

func sanitiseHostname(s string) string {
	var b strings.Builder

	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '-', r == '.', r == '_':
			b.WriteRune(r)
		}
	}

	if b.Len() == 0 {
		return "unknown"
	}

	return b.String()
}

// sshVersionString builds an SSH version string of the form
// "SSH-2.0-ttrun-<role>_<hostname>", which the peer can decode with
// hostnameFromSSHVersion to obtain the sender's nice-name.
func sshVersionString(role string) string {
	return "SSH-2.0-ttrun-" + role + "_" + localHostname()
}

// hostnameFromSSHVersion decodes the hostname encoded by sshVersionString.
// Returns an empty string if the format is unrecognised.
func hostnameFromSSHVersion(version []byte) string {
	s := strings.TrimPrefix(string(version), "SSH-2.0-")

	idx := strings.LastIndex(s, "_")
	if idx == -1 {
		return ""
	}

	return s[idx+1:]
}

// authorizedKeyEntry is one parsed line from authorized_keys.
type authorizedKeyEntry struct {
	key     ssh.PublicKey
	comment string
}

func readAuthorizedKeys(path string) ([]authorizedKeyEntry, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, fmt.Errorf("read authorized_keys: %w", err)
	}

	var entries []authorizedKeyEntry

	rest := data
	for len(rest) > 0 {
		key, comment, _, next, err := ssh.ParseAuthorizedKey(rest)
		if err != nil {
			break
		}

		entries = append(entries, authorizedKeyEntry{key: key, comment: comment})
		rest = next
	}

	return entries, nil
}

func authorizedKeyAllowed(path string, offered ssh.PublicKey) (bool, error) {
	entries, err := readAuthorizedKeys(path)
	if err != nil {
		return false, err
	}

	offeredBytes := offered.Marshal()

	for _, e := range entries {
		if bytes.Equal(e.key.Marshal(), offeredBytes) {
			return true, nil
		}
	}

	return false, nil
}

func appendAuthorizedKey(path string, key ssh.PublicKey, comment string) error {
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	line := append(bytes.TrimRight(ssh.MarshalAuthorizedKey(key), "\n"), ' ')
	line = append(line, []byte(comment)...)
	line = append(line, '\n')

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open authorized_keys: %w", err)
	}

	_, writeErr := f.Write(line)
	closeErr := f.Close()

	if writeErr != nil {
		return fmt.Errorf("write authorized_keys: %w", writeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close authorized_keys: %w", closeErr)
	}

	return nil
}

// known_hosts handling intentionally uses a minimal subset of the OpenSSH
// format: one entry per line, plain (un-hashed) host[:port] in the first
// field. Hosts on the default port 22022 are stored without an explicit
// port to match how addrs are normalised.

type knownHostStatus int

const (
	knownHostUnknown knownHostStatus = iota
	knownHostMatch
	knownHostMismatch
)

type knownHostResult struct {
	status   knownHostStatus
	existing ssh.PublicKey
}

func normalizeHostPort(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}

	if port == "22022" {
		return host
	}

	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}

	return host + ":" + port
}

func lookupKnownHost(path, addr string, offered ssh.PublicKey) (knownHostResult, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return knownHostResult{status: knownHostUnknown}, nil
	}

	if err != nil {
		return knownHostResult{}, fmt.Errorf("read known_hosts: %w", err)
	}

	want := normalizeHostPort(addr)
	offeredBytes := offered.Marshal()

	rest := data
	for len(rest) > 0 {
		_, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			rest = next

			continue
		}

		rest = next

		if !slices.Contains(hosts, want) {
			continue
		}

		if bytes.Equal(key.Marshal(), offeredBytes) {
			return knownHostResult{status: knownHostMatch}, nil
		}

		return knownHostResult{status: knownHostMismatch, existing: key}, nil
	}

	return knownHostResult{status: knownHostUnknown}, nil
}

func appendKnownHost(path, addr string, key ssh.PublicKey) error {
	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err != nil {
		return fmt.Errorf("create config dir: %w", err)
	}

	line := normalizeHostPort(addr) + " " + strings.TrimRight(string(ssh.MarshalAuthorizedKey(key)), "\n") + "\n"

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open known_hosts: %w", err)
	}

	_, writeErr := f.Write([]byte(line))
	closeErr := f.Close()

	if writeErr != nil {
		return fmt.Errorf("write known_hosts: %w", writeErr)
	}

	if closeErr != nil {
		return fmt.Errorf("close known_hosts: %w", closeErr)
	}

	return nil
}
