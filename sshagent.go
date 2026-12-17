package main

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"filippo.io/age"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// An SSH agent never hands out private keys and cannot decrypt, so it cannot
// unwrap age's standard ssh-ed25519 or ssh-rsa stanzas. What it can do is
// sign, and Ed25519 and RSA PKCS#1 v1.5 signatures are deterministic: the
// same key signing the same message always produces the same signature. The
// ttrun-ssh-agent stanza uses that signature, an SSHSIG over a random
// per-stanza salt, as the input to a key that wraps the age file key.
//
//	-> ttrun-ssh-agent <tag> <salt>
//	<ChaCha20-Poly1305 wrapped file key>
//
// Producing the stanza takes a signature too, so it is only written for keys
// that are in the agent at export time. It is added next to the standard SSH
// stanza, which keeps the bundle readable by plain age with the key file.
const (
	agentStanzaType  = "ttrun-ssh-agent"
	agentLabel       = "ttrun-ssh-agent v1"
	agentSaltSize    = 32
	agentFileKeySize = 16
)

// agentKeyUsable reports whether the agent signs with the key type
// deterministically. ECDSA signatures are randomised, and security-key
// signatures carry a counter, so neither can derive a stable key.
func agentKeyUsable(pub ssh.PublicKey) bool {
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoRSA:
		return true
	}

	return false
}

// connectAgent dials $SSH_AUTH_SOCK. It returns nil, with no error, when no
// agent is configured.
func connectAgent() (agent.ExtendedAgent, func(), error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, nil
	}

	conn, err := net.Dial("unix", sock) //nolint:gosec // the user's own agent socket
	if err != nil {
		return nil, nil, fmt.Errorf("connect to ssh agent: %w", err)
	}

	return agent.NewClient(conn), func() { _ = conn.Close() }, nil
}

// agentKeys lists the agent's keys that can be used for bundles.
func agentKeys(ag agent.ExtendedAgent) ([]ssh.PublicKey, error) {
	keys, err := ag.List()
	if err != nil {
		return nil, fmt.Errorf("list ssh agent keys: %w", err)
	}

	var out []ssh.PublicKey

	for _, k := range keys {
		if agentKeyUsable(k) {
			out = append(out, k)
		}
	}

	return out, nil
}

// agentHasKey reports whether the agent holds pub.
func agentHasKey(ag agent.ExtendedAgent, pub ssh.PublicKey) (bool, error) {
	keys, err := agentKeys(ag)
	if err != nil {
		return false, err
	}

	want := pub.Marshal()

	for _, k := range keys {
		if bytes.Equal(k.Marshal(), want) {
			return true, nil
		}
	}

	return false, nil
}

func agentTag(pub ssh.PublicKey) string {
	h := sha256.Sum256(pub.Marshal())

	return base64.RawStdEncoding.EncodeToString(h[:4])
}

// agentSigNamespace is the SSHSIG namespace the challenge is signed under.
const agentSigNamespace = "ttrun-bundle"

// agentChallenge is the payload the agent signs: an SSHSIG signing blob, as
// ssh-keygen -Y sign would produce, over the salt. Using the SSHSIG layout
// with a namespace of our own keeps the signature from being usable for
// anything else, and lets agents that only sign what they can classify
// (SSHSIG or SSH authentication) show the request for what it is.
func agentChallenge(salt []byte) []byte {
	digest := sha512.Sum512(salt)

	blob := ssh.Marshal(struct {
		Namespace     string
		Reserved      string
		HashAlgorithm string
		Hash          []byte
	}{
		Namespace:     agentSigNamespace,
		HashAlgorithm: "sha512",
		Hash:          digest[:],
	})

	return append([]byte("SSHSIG"), blob...)
}

// agentWrapKey asks the agent to sign the stanza's challenge and derives the
// wrapping key from the signature.
func agentWrapKey(ag agent.ExtendedAgent, pub ssh.PublicKey, salt []byte) ([]byte, error) {
	var flags agent.SignatureFlags

	if pub.Type() == ssh.KeyAlgoRSA {
		// What ssh-keygen -Y sign uses for RSA keys.
		flags = agent.SignatureFlagRsaSha512
	}

	sig, err := ag.SignWithFlags(pub, agentChallenge(salt), flags)
	if err != nil {
		return nil, fmt.Errorf("ssh agent signature with %s: %w", ssh.FingerprintSHA256(pub), err)
	}

	key, err := hkdf.Key(sha256.New, sig.Blob, salt, agentLabel, chacha20poly1305.KeySize)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}

	return key, nil
}

// agentRecipient wraps the file key in a ttrun-ssh-agent stanza.
type agentRecipient struct {
	agent agent.ExtendedAgent
	pub   ssh.PublicKey
}

func (r *agentRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	salt := make([]byte, agentSaltSize)

	_, err := rand.Read(salt)
	if err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}

	key, err := agentWrapKey(r.agent, r.pub, salt)
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", err)
	}

	// Every stanza gets a fresh salt and so a fresh key, which makes the
	// zero nonce safe, as in age's own stanzas.
	nonce := make([]byte, chacha20poly1305.NonceSize)

	return []*age.Stanza{{
		Type: agentStanzaType,
		Args: []string{
			agentTag(r.pub),
			base64.RawStdEncoding.EncodeToString(salt),
		},
		Body: aead.Seal(nil, nonce, fileKey, nil), //nolint:gosec // the key is fresh, see above
	}}, nil
}

// agentIdentity unwraps ttrun-ssh-agent stanzas for one key in the agent.
type agentIdentity struct {
	agent agent.ExtendedAgent
	pub   ssh.PublicKey
}

func (i *agentIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	tag := agentTag(i.pub)

	for _, s := range stanzas {
		if s.Type != agentStanzaType || len(s.Args) != 2 || s.Args[0] != tag {
			continue
		}

		salt, err := base64.RawStdEncoding.Strict().DecodeString(s.Args[1])
		if err != nil || len(salt) != agentSaltSize {
			return nil, errors.New("malformed ttrun-ssh-agent stanza")
		}

		if len(s.Body) != agentFileKeySize+chacha20poly1305.Overhead {
			return nil, errors.New("malformed ttrun-ssh-agent stanza")
		}

		key, err := agentWrapKey(i.agent, i.pub, salt)
		if err != nil {
			return nil, err
		}

		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, fmt.Errorf("create cipher: %w", err)
		}

		fileKey, err := aead.Open(nil, make([]byte, chacha20poly1305.NonceSize), s.Body, nil)
		if err != nil {
			// The tag is only four bytes, so another key can share it.
			continue
		}

		return fileKey, nil
	}

	return nil, age.ErrIncorrectIdentity
}

// agentIdentities returns an identity for every usable key in the agent.
func agentIdentities(ag agent.ExtendedAgent) ([]age.Identity, error) {
	keys, err := agentKeys(ag)
	if err != nil {
		return nil, err
	}

	ids := make([]age.Identity, 0, len(keys))

	for _, k := range keys {
		ids = append(ids, &agentIdentity{agent: ag, pub: k})
	}

	return ids, nil
}

// sshRecipientKey returns the SSH public key behind a recipient line, or nil
// for a native age recipient.
func sshRecipientKey(line string) (ssh.PublicKey, error) {
	if !strings.HasPrefix(line, "ssh-") {
		return nil, nil //nolint:nilnil // documented: nil for a native age recipient
	}

	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)) //nolint:dogsled // only the key matters
	if err != nil {
		return nil, fmt.Errorf("parse ssh recipient: %w", err)
	}

	return pub, nil
}
