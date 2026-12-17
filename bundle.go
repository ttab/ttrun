package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"github.com/ttab/ttrun/internal/store"
	"github.com/ttab/ttrun/resolve"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// bundleVersion is bumped whenever the bundle layout changes in a way an
// older ttrun could misread.
const bundleVersion = 1

// bundle is the plaintext payload of an export. It holds the global config,
// every profile and the decrypted local:// secrets. The vault cache is left
// out (it is rebuilt on demand) and so are the SSH keys, known_hosts and
// authorized_keys, which describe the identity of one machine.
type bundle struct {
	Version  int                        `json:"version"`
	Created  time.Time                  `json:"created"`
	Hostname string                     `json:"hostname,omitempty"`
	Config   resolve.Config             `json:"config"`
	Profiles map[string]resolve.Profile `json:"profiles,omitempty"`
	Secrets  map[string]string          `json:"secrets,omitempty"`
}

// collectBundle gathers the current setup into a bundle.
func collectBundle(keyFn store.KeyFunc) (bundle, error) {
	cfg, err := resolve.LoadConfig()
	if err != nil {
		return bundle{}, err
	}

	profiles, err := resolve.LoadProfiles()
	if err != nil {
		return bundle{}, err
	}

	secrets := store.New(store.SecretsPath(), keyFn)

	names, err := secrets.List("")
	if err != nil {
		return bundle{}, err
	}

	values := make(map[string]string, len(names))

	for _, name := range names {
		v, err := secrets.Get(name)
		if err != nil {
			return bundle{}, fmt.Errorf("read secret %q: %w", name, err)
		}

		values[name] = v
	}

	host, _ := os.Hostname()

	return bundle{
		Version:  bundleVersion,
		Created:  time.Now().UTC().Truncate(time.Second),
		Hostname: host,
		Config:   cfg,
		Profiles: profiles,
		Secrets:  values,
	}, nil
}

// sealBundle encrypts b to the recipients, optionally ASCII-armoured.
func sealBundle(b bundle, recipients []age.Recipient, armored bool) ([]byte, error) {
	plain, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("marshal bundle: %w", err)
	}

	var buf bytes.Buffer

	var dst io.Writer = &buf

	var armorW io.WriteCloser

	if armored {
		armorW = armor.NewWriter(&buf)
		dst = armorW
	}

	w, err := age.Encrypt(dst, recipients...)
	if err != nil {
		return nil, fmt.Errorf("encrypt bundle: %w", err)
	}

	_, err = w.Write(plain)
	if err != nil {
		return nil, fmt.Errorf("encrypt bundle: %w", err)
	}

	err = w.Close()
	if err != nil {
		return nil, fmt.Errorf("encrypt bundle: %w", err)
	}

	if armorW != nil {
		err = armorW.Close()
		if err != nil {
			return nil, fmt.Errorf("armor bundle: %w", err)
		}
	}

	return buf.Bytes(), nil
}

// dearmor returns the binary age file, decoding ASCII armour if present.
func dearmor(data []byte) ([]byte, error) {
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte(armor.Header)) {
		return data, nil
	}

	out, err := io.ReadAll(armor.NewReader(bytes.NewReader(data)))
	if err != nil {
		return nil, fmt.Errorf("decode armor: %w", err)
	}

	return out, nil
}

// isPassphraseEncrypted reports whether the age file was sealed with a
// passphrase (an scrypt stanza) rather than to recipients.
func isPassphraseEncrypted(data []byte) (bool, error) {
	header, err := age.ExtractHeader(bytes.NewReader(data))
	if err != nil {
		return false, fmt.Errorf("read age header: %w", err)
	}

	return bytes.Contains(header, []byte("\n-> scrypt ")), nil
}

// openBundle decrypts a (binary, de-armoured) age file and decodes the
// bundle inside it.
func openBundle(data []byte, identities []age.Identity) (bundle, error) {
	r, err := age.Decrypt(bytes.NewReader(data), identities...)
	if err != nil {
		return bundle{}, fmt.Errorf("decrypt bundle: %w", err)
	}

	plain, err := io.ReadAll(r)
	if err != nil {
		return bundle{}, fmt.Errorf("decrypt bundle: %w", err)
	}

	var b bundle

	err = json.Unmarshal(plain, &b)
	if err != nil {
		return bundle{}, fmt.Errorf("decode bundle: %w", err)
	}

	if b.Version != bundleVersion {
		return bundle{}, fmt.Errorf("unsupported bundle version %d (this ttrun reads version %d)",
			b.Version, bundleVersion)
	}

	return b, nil
}

// importChange is one planned change. Conflicts are changes that would
// replace an existing, different value.
type importChange struct {
	kind     string // "secret", "profile" or "config"
	name     string
	conflict bool
}

func (c importChange) String() string {
	return c.kind + " " + c.name
}

// importPlan is what applying a bundle would do to the current setup.
type importPlan struct {
	changes   []importChange
	unchanged int

	config   resolve.Config
	profiles map[string]resolve.Profile
	secrets  map[string]string // only the secrets that need writing
}

func (p importPlan) conflicts() []importChange {
	var out []importChange

	for _, c := range p.changes {
		if c.conflict {
			out = append(out, c)
		}
	}

	return out
}

// planImport compares the bundle with the current setup. With overwrite,
// values from the bundle replace differing local ones; without it they are
// recorded as conflicts and the existing value is kept in the plan.
func planImport(b bundle, keyFn store.KeyFunc, overwrite bool) (importPlan, error) {
	var plan importPlan

	// Secrets.
	secrets := store.New(store.SecretsPath(), keyFn)
	plan.secrets = make(map[string]string)

	for _, name := range slices.Sorted(maps.Keys(b.Secrets)) {
		want := b.Secrets[name]

		have, err := secrets.Get(name)

		switch {
		case errors.Is(err, store.ErrNotFound):
			plan.secrets[name] = want
			plan.changes = append(plan.changes, importChange{kind: "secret", name: name})
		case err != nil:
			return importPlan{}, fmt.Errorf("read secret %q: %w", name, err)
		case have == want:
			plan.unchanged++
		default:
			if overwrite {
				plan.secrets[name] = want
			}

			plan.changes = append(plan.changes, importChange{kind: "secret", name: name, conflict: true})
		}
	}

	// Profiles.
	profiles, err := resolve.LoadProfiles()
	if err != nil {
		return importPlan{}, err
	}

	plan.profiles = profiles

	for _, name := range slices.Sorted(maps.Keys(b.Profiles)) {
		want := b.Profiles[name]

		have, ok := profiles[name]

		switch {
		case !ok:
			profiles[name] = want
			plan.changes = append(plan.changes, importChange{kind: "profile", name: name})
		case profileEqual(have, want):
			plan.unchanged++
		default:
			if overwrite {
				profiles[name] = want
			}

			plan.changes = append(plan.changes, importChange{kind: "profile", name: name, conflict: true})
		}
	}

	// Global config, field by field.
	cfg, err := resolve.LoadConfig()
	if err != nil {
		return importPlan{}, err
	}

	stringFields := []struct {
		name string
		dst  *string
		src  string
	}{
		{"default-vault-addr", &cfg.DefaultVaultAddr, b.Config.DefaultVaultAddr},
		{"remote", &cfg.Remote, b.Config.Remote},
		{"listen", &cfg.Listen, b.Config.Listen},
		{"api-endpoint-template", &cfg.APIEndpointTemplate, b.Config.APIEndpointTemplate},
	}

	for _, f := range stringFields {
		switch {
		case f.src == "" || *f.dst == f.src:
			if f.src != "" {
				plan.unchanged++
			}
		case *f.dst == "":
			*f.dst = f.src
			plan.changes = append(plan.changes, importChange{kind: "config", name: f.name})
		default:
			if overwrite {
				*f.dst = f.src
			}

			plan.changes = append(plan.changes, importChange{kind: "config", name: f.name, conflict: true})
		}
	}

	// cache is a plain bool, so "false" is indistinguishable from unset:
	// only an enabled cache is carried over.
	if b.Config.Cache {
		if cfg.Cache {
			plan.unchanged++
		} else {
			cfg.Cache = true

			plan.changes = append(plan.changes, importChange{kind: "config", name: "cache"})
		}
	}

	plan.config = cfg

	return plan, nil
}

// profileEqual compares profiles, treating nil and empty maps alike.
func profileEqual(a, b resolve.Profile) bool {
	norm := func(p resolve.Profile) resolve.Profile {
		if len(p.Variables) == 0 {
			p.Variables = nil
		}

		if len(p.Config.APIEndpoints) == 0 {
			p.Config.APIEndpoints = nil
		}

		return p
	}

	return reflect.DeepEqual(norm(a), norm(b))
}

// applyImport writes the plan. Secrets go first since they depend on the
// keychain, the most likely thing to fail on a fresh machine.
func applyImport(plan importPlan, keyFn store.KeyFunc) error {
	var touchedProfiles, touchedConfig bool

	for _, c := range plan.changes {
		switch c.kind {
		case "profile":
			touchedProfiles = true
		case "config":
			touchedConfig = true
		}
	}

	secrets := store.New(store.SecretsPath(), keyFn)

	for _, name := range slices.Sorted(maps.Keys(plan.secrets)) {
		err := secrets.Put(name, plan.secrets[name])
		if err != nil {
			return fmt.Errorf("write secret %q: %w", name, err)
		}
	}

	if touchedProfiles {
		err := resolve.SaveProfiles(plan.profiles)
		if err != nil {
			return err
		}
	}

	if touchedConfig {
		err := resolve.SaveConfig(plan.config)
		if err != nil {
			return err
		}
	}

	return nil
}

// parseRecipients turns -r values and the lines of -R files into age
// recipients. Both native age keys and SSH public keys are accepted.
func parseRecipients(values, files []string) ([]age.Recipient, error) {
	lines, err := recipientLines(values, files)
	if err != nil {
		return nil, err
	}

	return parseRecipientLines(lines)
}

// recipientLines collects -r values and the non-comment lines of -R files.
func recipientLines(values, files []string) ([]string, error) {
	lines := slices.Clone(values)

	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read recipients file: %w", err)
		}

		for line := range strings.Lines(string(data)) {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}

			lines = append(lines, line)
		}
	}

	return lines, nil
}

func parseRecipientLines(lines []string) ([]age.Recipient, error) {
	out := make([]age.Recipient, 0, len(lines))

	for _, line := range lines {
		r, err := parseRecipient(line)
		if err != nil {
			return nil, err
		}

		out = append(out, r)
	}

	return out, nil
}

func parseRecipient(s string) (age.Recipient, error) {
	if strings.HasPrefix(s, "ssh-") {
		r, err := agessh.ParseRecipient(s) //nolint:staticcheck // existing recipients are ordinary SSH keys
		if err != nil {
			return nil, fmt.Errorf("parse ssh recipient: %w", err)
		}

		return r, nil
	}

	rs, err := age.ParseRecipients(strings.NewReader(s)) //nolint:staticcheck // existing recipients are X25519
	if err != nil {
		return nil, fmt.Errorf("parse recipient %q: %w", s, err)
	}

	if len(rs) != 1 {
		return nil, fmt.Errorf("parse recipient %q: expected exactly one key", s)
	}

	return rs[0], nil
}

// parseIdentityFile reads an age identity file or an SSH private key.
// Passphrase-protected SSH keys prompt for their passphrase when used.
func parseIdentityFile(path string) ([]age.Identity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read identity file: %w", err)
	}

	if !bytes.Contains(data, []byte("-----BEGIN")) {
		ids, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("parse identity file %s: %w", path, err)
		}

		return ids, nil
	}

	id, err := agessh.ParseIdentity(data)

	var missing *ssh.PassphraseMissingError

	switch {
	case errors.As(err, &missing):
		pub := missing.PublicKey
		if pub == nil {
			pub, err = readSSHPublicKey(path + ".pub")
			if err != nil {
				return nil, err
			}
		}

		enc, err := agessh.NewEncryptedSSHIdentity(pub, data, func() ([]byte, error) {
			pw, err := readTTYPassword(fmt.Sprintf("Enter passphrase for %s: ", path))

			return []byte(pw), err
		})
		if err != nil {
			return nil, fmt.Errorf("parse identity file %s: %w", path, err)
		}

		return []age.Identity{enc}, nil
	case err != nil:
		return nil, fmt.Errorf("parse identity file %s: %w", path, err)
	}

	return []age.Identity{id}, nil
}

func readSSHPublicKey(path string) (ssh.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("encrypted ssh key needs its public key: %w", err)
	}

	pub, _, _, _, err := ssh.ParseAuthorizedKey(data) //nolint:dogsled // only the key matters
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}

	return pub, nil
}

// readTTYPassword prompts on the controlling terminal, falling back to
// /dev/tty when stdin is redirected (e.g. the bundle is piped in).
func readTTYPassword(prompt string) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readPassword(prompt)
	}

	tty, err := os.Open("/dev/tty")
	if err != nil {
		return "", errors.New("a passphrase is needed but there is no terminal to prompt on")
	}

	defer tty.Close()

	fmt.Fprint(os.Stderr, prompt)

	pw, err := term.ReadPassword(int(tty.Fd()))

	fmt.Fprintln(os.Stderr)

	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}

	return string(pw), nil
}

// defaultRecipientLines is what export encrypts to without -r/-R: the
// default SSH public key, or failing that the usable keys in the SSH agent.
func defaultRecipientLines() ([]string, error) {
	pubPath, ok := defaultSSHKey(".pub")
	if ok {
		fmt.Fprintf(os.Stderr, "ttrun: encrypting to %s\n", pubPath)

		return recipientLines(nil, []string{pubPath})
	}

	ag, closeAgent, err := connectAgent()
	if err != nil {
		return nil, err
	}

	var keys []ssh.PublicKey

	if ag != nil {
		defer closeAgent()

		keys, err = agentKeys(ag)
		if err != nil {
			return nil, err
		}
	}

	if len(keys) == 0 {
		return nil, errors.New("no ~/.ssh/id_ed25519.pub or ~/.ssh/id_rsa.pub found and no " +
			"ed25519 or RSA key in the ssh agent; pass --recipient, --recipients-file or --passphrase")
	}

	lines := make([]string, 0, len(keys))

	for _, k := range keys {
		fmt.Fprintf(os.Stderr, "ttrun: encrypting to ssh agent key %s\n", ssh.FingerprintSHA256(k))

		lines = append(lines, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))))
	}

	return lines, nil
}

// agentRecipients returns a ttrun-ssh-agent recipient for every SSH
// recipient whose key is in the agent, so that import can decrypt with the
// agent as well as with the key file. Without an agent it returns nothing.
func agentRecipients(lines []string) ([]age.Recipient, error) {
	ag, closeAgent, err := connectAgent()
	if err != nil || ag == nil {
		return nil, err
	}

	defer closeAgent()

	var out []age.Recipient

	for _, line := range lines {
		pub, err := sshRecipientKey(line)
		if err != nil {
			return nil, err
		}

		if pub == nil || !agentKeyUsable(pub) {
			continue
		}

		has, err := agentHasKey(ag, pub)
		if err != nil {
			return nil, err
		}

		if !has {
			continue
		}

		// Wrap is called by age.Encrypt, after this function returns,
		// so the recipient needs its own connection.
		out = append(out, &lazyAgentRecipient{pub: pub})
	}

	return out, nil
}

// lazyAgentRecipient connects to the agent when the file key is wrapped.
type lazyAgentRecipient struct {
	pub ssh.PublicKey
}

func (r *lazyAgentRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	ag, closeAgent, err := connectAgent()
	if err != nil {
		return nil, err
	}

	if ag == nil {
		return nil, errors.New("ssh agent went away")
	}

	defer closeAgent()

	return (&agentRecipient{agent: ag, pub: r.pub}).Wrap(fileKey)
}

type exportOptions struct {
	output          string
	recipients      []string
	recipientsFiles []string
	armor           bool
	passphrase      bool
}

// defaultSSHKeys are the keys export and import fall back to, in order of
// preference, relative to the home directory.
var defaultSSHKeys = []string{".ssh/id_ed25519", ".ssh/id_rsa"}

// defaultSSHKey returns the first default SSH key that exists on disk with
// the given suffix ("" for the private key, ".pub" for the public key).
func defaultSSHKey(suffix string) (string, bool) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false
	}

	for _, rel := range defaultSSHKeys {
		path := filepath.Join(home, rel) + suffix

		_, err := os.Stat(path)
		if err == nil {
			return path, true
		}
	}

	return "", false
}

func promptNewPassphrase() (age.Recipient, error) {
	pass, err := readTTYPassword("Passphrase for the bundle: ")
	if err != nil {
		return nil, err
	}

	if pass == "" {
		return nil, errors.New("empty passphrase")
	}

	confirm, err := readTTYPassword("Confirm passphrase: ")
	if err != nil {
		return nil, err
	}

	if pass != confirm {
		return nil, errors.New("passphrases do not match")
	}

	r, err := age.NewScryptRecipient(pass)
	if err != nil {
		return nil, fmt.Errorf("passphrase recipient: %w", err)
	}

	return r, nil
}

func runExport(opts exportOptions) error {
	if opts.output == "" {
		return errors.New("usage: ttrun export [-a] [-r recipient]... [-R file]... [--passphrase] <file|->")
	}

	toStdout := opts.output == "-"

	if toStdout && !opts.armor && term.IsTerminal(int(os.Stdout.Fd())) {
		return errors.New("refusing to write a binary bundle to a terminal; use --armor or a file")
	}

	lines, err := recipientLines(opts.recipients, opts.recipientsFiles)
	if err != nil {
		return err
	}

	var recipients []age.Recipient

	switch {
	case opts.passphrase && len(lines) > 0:
		return errors.New("--passphrase cannot be combined with --recipient or --recipients-file")
	case opts.passphrase:
		r, err := promptNewPassphrase()
		if err != nil {
			return err
		}

		recipients = []age.Recipient{r}
	default:
		if len(lines) == 0 {
			lines, err = defaultRecipientLines()
			if err != nil {
				return err
			}
		}

		recipients, err = parseRecipientLines(lines)
		if err != nil {
			return err
		}

		extra, err := agentRecipients(lines)
		if err != nil {
			return err
		}

		recipients = append(recipients, extra...)
	}

	b, err := collectBundle(store.KeyProvider())
	if err != nil {
		return err
	}

	sealed, err := sealBundle(b, recipients, opts.armor)
	if err != nil {
		return err
	}

	if toStdout {
		_, err = os.Stdout.Write(sealed)
		if err != nil {
			return fmt.Errorf("write bundle: %w", err)
		}
	} else {
		err = os.WriteFile(opts.output, sealed, 0o600)
		if err != nil {
			return fmt.Errorf("write bundle: %w", err)
		}
	}

	fmt.Fprintf(os.Stderr, "ttrun: exported %d profile(s), %d secret(s) and global config\n",
		len(b.Profiles), len(b.Secrets))

	return nil
}

// defaultIdentities is what import decrypts with without -i: the keys in
// the SSH agent, tried first since they need no passphrase, then the default
// SSH private key. The returned func closes the agent connection.
func defaultIdentities() ([]age.Identity, func(), error) {
	var identities []age.Identity

	closeAgent := func() {}

	ag, closeFn, err := connectAgent()

	switch {
	case err != nil:
		// A stale SSH_AUTH_SOCK shouldn't stop a key file from working.
		fmt.Fprintf(os.Stderr, "ttrun: %v\n", err)
	case ag != nil:
		closeAgent = closeFn

		ids, err := agentIdentities(ag)
		if err != nil {
			closeAgent()

			return nil, nil, err
		}

		identities = append(identities, ids...)
	}

	keyPath, ok := defaultSSHKey("")
	if ok {
		ids, err := parseIdentityFile(keyPath)
		if err != nil {
			closeAgent()

			return nil, nil, err
		}

		identities = append(identities, ids...)
	}

	if len(identities) == 0 {
		closeAgent()

		return nil, nil, errors.New("bundle is encrypted to recipients and neither the ssh agent " +
			"nor ~/.ssh/id_ed25519 or ~/.ssh/id_rsa has a usable key; pass --identity with a matching key")
	}

	return identities, closeAgent, nil
}

type importOptions struct {
	input      string
	identities []string
	overwrite  bool
	dryRun     bool
}

func runImport(opts importOptions) error {
	if opts.input == "" {
		return errors.New("usage: ttrun import [-i identity]... [--overwrite] [--dry-run] <file|->")
	}

	var (
		raw []byte
		err error
	)

	if opts.input == "-" {
		raw, err = io.ReadAll(bufio.NewReader(os.Stdin))
	} else {
		raw, err = os.ReadFile(opts.input)
	}

	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}

	data, err := dearmor(raw)
	if err != nil {
		return err
	}

	var identities []age.Identity

	for _, path := range opts.identities {
		ids, err := parseIdentityFile(path)
		if err != nil {
			return err
		}

		identities = append(identities, ids...)
	}

	if len(identities) == 0 {
		scrypt, err := isPassphraseEncrypted(data)
		if err != nil {
			return err
		}

		if !scrypt {
			ids, closeAgent, err := defaultIdentities()
			if err != nil {
				return err
			}

			defer closeAgent()

			identities = ids
		}
	}

	if len(identities) == 0 {
		pass, err := readTTYPassword("Passphrase for the bundle: ")
		if err != nil {
			return err
		}

		id, err := age.NewScryptIdentity(pass)
		if err != nil {
			return fmt.Errorf("passphrase identity: %w", err)
		}

		identities = []age.Identity{id}
	}

	b, err := openBundle(data, identities)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "ttrun: bundle from %s, created %s\n",
		cmp.Or(b.Hostname, "unknown host"), b.Created.Local().Format(time.DateTime))

	keyFn := store.KeyProvider()

	plan, err := planImport(b, keyFn, opts.overwrite)
	if err != nil {
		return err
	}

	for _, c := range plan.changes {
		switch {
		case !c.conflict:
			fmt.Fprintf(os.Stderr, "  + %s\n", c)
		case opts.overwrite:
			fmt.Fprintf(os.Stderr, "  ~ %s (overwritten)\n", c)
		default:
			fmt.Fprintf(os.Stderr, "  ! %s (differs locally)\n", c)
		}
	}

	fmt.Fprintf(os.Stderr, "ttrun: %d change(s), %d already up to date\n",
		len(plan.changes), plan.unchanged)

	conflicts := plan.conflicts()

	if opts.dryRun {
		if len(conflicts) > 0 && !opts.overwrite {
			fmt.Fprintln(os.Stderr, "ttrun: items marked ! differ locally; an import would need --overwrite")
		}

		fmt.Fprintln(os.Stderr, "ttrun: dry run, nothing written")

		return nil
	}

	if len(conflicts) > 0 && !opts.overwrite {
		return fmt.Errorf("%d item(s) differ from the local setup; nothing was imported. "+
			"Re-run with --overwrite to replace them with the bundle's values", len(conflicts))
	}

	return applyImport(plan, keyFn)
}
