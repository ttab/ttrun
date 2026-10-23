package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type config struct {
	DefaultVaultAddr    string `json:"default_vault_addr,omitempty"`
	Cache               bool   `json:"cache,omitempty"`
	Remote              string `json:"remote,omitempty"`
	Listen              string `json:"listen,omitempty"`
	APIEndpointTemplate string `json:"api_endpoint_template,omitempty"`

	// APIEndpoints is the merged profile-scoped map of api name → override
	// URL. It is populated from the active profile during
	// loadEffectiveConfig and never serialised to the global config file.
	APIEndpoints map[string]string `json:"-"`
}

func configPath() string {
	return filepath.Join(os.Getenv("HOME"), ".config", "ttrun", "config.json")
}

func loadConfig() (config, error) {
	data, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return config{}, nil
	}

	if err != nil {
		return config{}, fmt.Errorf("read config: %w", err)
	}

	var cfg config

	err = json.Unmarshal(data, &cfg)
	if err != nil {
		return config{}, fmt.Errorf("parse config: %w", err)
	}

	return cfg, nil
}

func saveConfig(cfg config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	dir := filepath.Dir(configPath())

	err = os.MkdirAll(dir, 0o755)
	if err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	err = os.WriteFile(configPath(), append(data, '\n'), 0o644)
	if err != nil {
		return fmt.Errorf("write config: %w", err)
	}

	return nil
}

type profile struct {
	Config    profileConfig     `yaml:"config,omitempty"`
	Variables map[string]string `yaml:"variables,omitempty"`
}

type profileConfig struct {
	VaultAddr           string            `yaml:"vault_addr,omitempty"`
	Cache               *bool             `yaml:"cache,omitempty"`
	APIEndpointTemplate string            `yaml:"api_endpoint_template,omitempty"`
	APIEndpoints        map[string]string `yaml:"api_endpoints,omitempty"`
}

func profilesPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		dir = filepath.Join(os.Getenv("HOME"), ".config")
	}

	return filepath.Join(dir, "ttrun", "profiles.yaml")
}

func loadProfiles() (map[string]profile, error) {
	data, err := os.ReadFile(profilesPath())
	if errors.Is(err, os.ErrNotExist) {
		return make(map[string]profile), nil
	}

	if err != nil {
		return nil, fmt.Errorf("read profiles: %w", err)
	}

	var profiles map[string]profile

	err = yaml.Unmarshal(data, &profiles)
	if err != nil {
		return nil, fmt.Errorf("parse profiles: %w", err)
	}

	if profiles == nil {
		profiles = make(map[string]profile)
	}

	return profiles, nil
}

func saveProfiles(profiles map[string]profile) error {
	data, err := yaml.Marshal(profiles)
	if err != nil {
		return fmt.Errorf("marshal profiles: %w", err)
	}

	dir := filepath.Dir(profilesPath())

	err = os.MkdirAll(dir, 0o755)
	if err != nil {
		return fmt.Errorf("create profiles directory: %w", err)
	}

	err = os.WriteFile(profilesPath(), data, 0o644)
	if err != nil {
		return fmt.Errorf("write profiles: %w", err)
	}

	return nil
}

func mergeProfileConfig(base config, p profile) config {
	if p.Config.VaultAddr != "" {
		base.DefaultVaultAddr = p.Config.VaultAddr
	}

	if p.Config.Cache != nil {
		base.Cache = *p.Config.Cache
	}

	if p.Config.APIEndpointTemplate != "" {
		base.APIEndpointTemplate = p.Config.APIEndpointTemplate
	}

	if len(p.Config.APIEndpoints) > 0 {
		base.APIEndpoints = make(map[string]string, len(p.Config.APIEndpoints))
		for k, v := range p.Config.APIEndpoints {
			base.APIEndpoints[k] = v
		}
	}

	return base
}

// resolveProfile determines the active profile from CLI flag, TTRUN_PROFILE
// env var, and front matter (in that priority order). It warns when an
// external source overrides the front matter profile.
func resolveProfile(flagProfile, frontMatterProfile string) string {
	envProfile := os.Getenv("TTRUN_PROFILE")

	if flagProfile != "" {
		if frontMatterProfile != "" && flagProfile != frontMatterProfile {
			fmt.Fprintf(os.Stderr, "ttrun: warning: --profile %q overrides env file profile %q\n",
				flagProfile, frontMatterProfile)
		}

		return flagProfile
	}

	if envProfile != "" {
		if frontMatterProfile != "" && envProfile != frontMatterProfile {
			fmt.Fprintf(os.Stderr, "ttrun: warning: TTRUN_PROFILE=%q overrides env file profile %q\n",
				envProfile, frontMatterProfile)
		}

		return envProfile
	}

	return frontMatterProfile
}

func loadEffectiveConfig(profileName string) (config, map[string]string, error) {
	cfg, err := loadConfig()
	if err != nil {
		return config{}, nil, err
	}

	if profileName == "" {
		return cfg, nil, nil
	}

	profiles, err := loadProfiles()
	if err != nil {
		return config{}, nil, err
	}

	p, ok := profiles[profileName]
	if !ok {
		return config{}, nil, fmt.Errorf("unknown profile %q", profileName)
	}

	cfg = mergeProfileConfig(cfg, p)

	vars := p.Variables
	if vars == nil {
		vars = make(map[string]string)
	}

	return cfg, vars, nil
}

func main() {
	err := runMain()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ttrun: %v\n", err)
		os.Exit(1)
	}
}

// keyProvider returns a function that lazily loads (and rotates if due)
// the storage encryption key on first call and caches the result for
// subsequent calls in the same process.
func keyProvider() func() (keyringEntry, error) {
	var (
		once  sync.Once
		entry keyringEntry
		err   error
	)

	return func() (keyringEntry, error) {
		once.Do(func() {
			entry, err = ensureCurrentKey()
		})

		return entry, err
	}
}

func logCmd(cmd *exec.Cmd, verbose bool, extraEnv []string) {
	if !verbose {
		return
	}

	parts := append(extraEnv, cmd.Args...)
	fmt.Fprintf(os.Stderr, "+ %s\n", strings.Join(parts, " "))

	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
}

func setupCmdEnv(cmd *exec.Cmd, verbose bool, extraEnv []string) {
	cmd.Env = append(os.Environ(), extraEnv...)
	logCmd(cmd, verbose, extraEnv)
}

func runSet(args []string, _ bool) error {
	if len(args) != 1 {
		return errors.New("usage: ttrun set <secret-path>")
	}

	path := args[0]

	value, err := readPassword(fmt.Sprintf("Enter secret for %s: ", path))
	if err != nil {
		return err
	}

	confirm, err := readPassword(fmt.Sprintf("Confirm secret for %s: ", path))
	if err != nil {
		return err
	}

	if value != confirm {
		return errors.New("secrets do not match")
	}

	store := newEncryptedStore(secretsPath(), keyProvider())

	return store.put(path, value)
}

func runConfigure(args []string, profileName string) error {
	if len(args) != 2 {
		return errors.New("usage: ttrun configure <key> <value>")
	}

	if profileName != "" {
		return configureProfile(profileName, args[0], args[1])
	}

	cfg, err := loadConfig()
	if err != nil {
		return err
	}

	switch args[0] {
	case "default-vault-addr":
		cfg.DefaultVaultAddr = args[1]
	case "cache":
		switch args[1] {
		case "true":
			cfg.Cache = true
		case "false":
			cfg.Cache = false
		default:
			return fmt.Errorf("cache value must be %q or %q, got %q", "true", "false", args[1])
		}
	case "remote":
		cfg.Remote = args[1]
	case "listen":
		cfg.Listen = args[1]
	case "api-endpoint-template":
		cfg.APIEndpointTemplate = args[1]
	default:
		return fmt.Errorf("unknown configuration key: %q", args[0])
	}

	return saveConfig(cfg)
}

func configureProfile(profileName, key, value string) error {
	profiles, err := loadProfiles()
	if err != nil {
		return err
	}

	p := profiles[profileName]

	switch key {
	case "default-vault-addr":
		p.Config.VaultAddr = value
	case "cache":
		switch value {
		case "true":
			v := true
			p.Config.Cache = &v
		case "false":
			v := false
			p.Config.Cache = &v
		default:
			return fmt.Errorf("cache value must be %q or %q, got %q", "true", "false", value)
		}
	case "api-endpoint-template":
		p.Config.APIEndpointTemplate = value
	default:
		return fmt.Errorf("unknown configuration key: %q", key)
	}

	profiles[profileName] = p

	return saveProfiles(profiles)
}

func runProfile(args []string) error {
	if len(args) < 1 || args[0] != "set" {
		return errors.New("usage: ttrun profile set <name> <key> <value>")
	}

	if len(args) != 4 {
		return errors.New("usage: ttrun profile set <name> <key> <value>")
	}

	name, key, value := args[1], args[2], args[3]

	profiles, err := loadProfiles()
	if err != nil {
		return err
	}

	p := profiles[name]
	if p.Variables == nil {
		p.Variables = make(map[string]string)
	}

	p.Variables[key] = value
	profiles[name] = p

	return saveProfiles(profiles)
}

// runProfileAPIEndpoint sets or clears a per-profile api:// override. With
// clear=true the override is removed; otherwise args are <profile> <api>
// <url> and the override is recorded.
func runProfileAPIEndpoint(args []string, clear bool) error {
	if clear {
		if len(args) != 2 {
			return errors.New("usage: ttrun profile api-endpoint --clear <profile> <api>")
		}
	} else if len(args) != 3 {
		return errors.New("usage: ttrun profile api-endpoint <profile> <api> <url>")
	}

	name, api := args[0], args[1]

	if api == "" {
		return errors.New("api name must not be empty")
	}

	if strings.ContainsAny(api, "/{}") {
		return fmt.Errorf("invalid api name %q: must not contain '/', '{' or '}'", api)
	}

	profiles, err := loadProfiles()
	if err != nil {
		return err
	}

	p := profiles[name]

	if clear {
		if _, ok := p.Config.APIEndpoints[api]; !ok {
			return fmt.Errorf("no api endpoint override for %q in profile %q", api, name)
		}

		delete(p.Config.APIEndpoints, api)

		if len(p.Config.APIEndpoints) == 0 {
			p.Config.APIEndpoints = nil
		}
	} else {
		if p.Config.APIEndpoints == nil {
			p.Config.APIEndpoints = make(map[string]string)
		}

		p.Config.APIEndpoints[api] = args[2]
	}

	profiles[name] = p

	return saveProfiles(profiles)
}

func runLs(args []string, _ bool) error {
	if len(args) > 1 {
		return errors.New("usage: ttrun ls [prefix]")
	}

	prefix := ""
	if len(args) == 1 {
		prefix = args[0]
	}

	store := newEncryptedStore(secretsPath(), keyProvider())

	names, err := store.list(prefix)
	if err != nil {
		return err
	}

	for _, n := range names {
		fmt.Println(n)
	}

	return nil
}

func runGet(args []string, _ bool) error {
	if len(args) != 1 {
		return errors.New("usage: ttrun get <secret-path>")
	}

	store := newEncryptedStore(secretsPath(), keyProvider())

	value, err := store.get(args[0])
	if errors.Is(err, errStoreNotFound) {
		return fmt.Errorf("get secret %q: not found", args[0])
	}

	if err != nil {
		return fmt.Errorf("get secret %q: %w", args[0], err)
	}

	fmt.Println(value)

	return nil
}

func runDirenv(args []string, verbose bool, profileName string) error {
	if len(args) > 0 && args[0] == "hook" {
		return runDirenvHook()
	}

	envFile := "ttrun.env"

	if len(args) == 1 {
		envFile = args[0]
	} else if len(args) > 1 {
		return errors.New("usage: ttrun direnv [envfile]")
	}

	ef, err := parseEnvFile(envFile)
	if err != nil {
		return err
	}

	cfg, vars, err := loadEffectiveConfig(resolveProfile(profileName, ef.profile))
	if err != nil {
		return err
	}

	entries, err := substituteEntryVars(ef.entries, vars)
	if err != nil {
		return err
	}

	resolver := newResolver(keyProvider(), cfg, vars, verbose)
	resolver.nonInteractive = true

	for _, e := range entries {
		resolved, err := interpolate(e.value, resolver.resolve)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ttrun direnv: skipping %s: %v\n", e.key, err)

			continue
		}

		fmt.Printf("export %s=%s\n", e.key, shellQuote(resolved))
	}

	return nil
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func runDirenvHook() error {
	fmt.Print(`use_ttrun() {
  watch_file "${1:-ttrun.env}"
  eval "$(ttrun direnv "$@")"
}
`)

	return nil
}

func hasLocalRefs(entries []envEntry) bool {
	for _, e := range entries {
		if !strings.Contains(e.value, "{{") {
			continue
		}

		rest := e.value

		for {
			i := strings.Index(rest, "{{")
			if i == -1 {
				break
			}

			rest = rest[i+2:]

			j := strings.Index(rest, "}}")
			if j == -1 {
				break
			}

			ref := rest[:j]
			rest = rest[j+2:]

			if strings.HasPrefix(ref, "local://") {
				return true
			}
		}
	}

	return false
}

type envEntry struct {
	key   string
	value string
}

type envFileResult struct {
	entries []envEntry
	profile string
}

func parseEnvFile(path string) (envFileResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return envFileResult{}, fmt.Errorf("open env file: %w", err)
	}

	return parseEnvFileBytes(data)
}

func parseEnvFileBytes(data []byte) (envFileResult, error) {
	lines := strings.Split(string(data), "\n")

	var result envFileResult

	bodyStart := 0

	// Check for front matter: YAML lines before a --- separator.
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "---" {
			fmContent := strings.Join(lines[:i], "\n")

			var fm struct {
				Profile string `yaml:"profile"`
			}

			err := yaml.Unmarshal([]byte(fmContent), &fm)
			if err != nil {
				return envFileResult{}, fmt.Errorf("parse front matter: %w", err)
			}

			result.profile = fm.Profile
			bodyStart = i + 1

			break
		}
	}

	for _, raw := range lines[bodyStart:] {
		line := strings.TrimSpace(raw)

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return envFileResult{}, fmt.Errorf("malformed line (no '='): %q", line)
		}

		result.entries = append(result.entries, envEntry{key: key, value: value})
	}

	return result, nil
}

func interpolate(value string, resolve func(string) (string, error)) (string, error) {
	var result strings.Builder

	rest := value

	for {
		openIdx := strings.Index(rest, "{{")
		if openIdx == -1 {
			result.WriteString(rest)

			break
		}

		result.WriteString(rest[:openIdx])

		rest = rest[openIdx+2:]

		closeIdx := strings.Index(rest, "}}")
		if closeIdx == -1 {
			return "", fmt.Errorf("unclosed '{{' in value: %q", value)
		}

		path := rest[:closeIdx]
		rest = rest[closeIdx+2:]

		secret, err := resolve(path)
		if err != nil {
			return "", fmt.Errorf("resolve %q: %w", path, err)
		}

		result.WriteString(secret)
	}

	return result.String(), nil
}

// findVarClose returns the index of the closing } for a ${...} expression.
// It handles quoted defaults like ${name:"value with } and \""}.
// s starts after the ${ opening.
func findVarClose(s string) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '}':
			return i
		case ':':
			if i+1 < len(s) && s[i+1] == '"' {
				for j := i + 2; j < len(s); j++ {
					if s[j] == '\\' && j+1 < len(s) {
						j++

						continue
					}

					if s[j] == '"' {
						if j+1 < len(s) && s[j+1] == '}' {
							return j + 1
						}

						return -1
					}
				}

				return -1
			}
		}
	}

	return -1
}

func unquoteDefault(s string) string {
	if len(s) < 2 || s[0] != '"' {
		return s
	}

	unquoted, err := strconv.Unquote(s)
	if err != nil {
		return s
	}

	return unquoted
}

func substituteVars(value string, vars map[string]string) (string, error) {
	var result strings.Builder

	rest := value

	for {
		idx := strings.Index(rest, "${")
		if idx == -1 {
			result.WriteString(rest)

			break
		}

		result.WriteString(rest[:idx])

		rest = rest[idx+2:]

		closeIdx := findVarClose(rest)
		if closeIdx == -1 {
			return "", fmt.Errorf("unclosed '${' in value: %q", value)
		}

		expr := rest[:closeIdx]
		rest = rest[closeIdx+1:]

		name, defaultVal, hasDefault := strings.Cut(expr, ":")

		val, ok := vars[name]
		if !ok {
			if !hasDefault {
				return "", fmt.Errorf("undefined variable ${%s}", name)
			}

			val = unquoteDefault(defaultVal)
		}

		result.WriteString(val)
	}

	return result.String(), nil
}

func substituteEntryVars(entries []envEntry, vars map[string]string) ([]envEntry, error) {
	result := make([]envEntry, len(entries))

	for i, e := range entries {
		val, err := substituteVars(e.value, vars)
		if err != nil {
			return nil, fmt.Errorf("substitute %s: %w", e.key, err)
		}

		result[i] = envEntry{key: e.key, value: val}
	}

	return result, nil
}

type resolver struct {
	secrets        *encryptedStore
	cache          *encryptedStore
	cfg            config
	vars           map[string]string
	vaultCache     map[string]map[string]string
	nonInteractive bool
	verbose        bool
	apiDepth       int
}

func newResolver(keyFn func() (keyringEntry, error), cfg config, vars map[string]string, verbose bool) *resolver {
	return &resolver{
		secrets:    newEncryptedStore(secretsPath(), keyFn),
		cache:      newEncryptedStore(cachePath(), keyFn),
		cfg:        cfg,
		vars:       vars,
		vaultCache: make(map[string]map[string]string),
		verbose:    verbose,
	}
}

func (r *resolver) resolve(ref string) (string, error) {
	if strings.HasPrefix(ref, "vault://") {
		return r.resolveVault(ref)
	}

	if strings.HasPrefix(ref, "api://") {
		return r.resolveAPI(ref)
	}

	if !strings.HasPrefix(ref, "local://") {
		return "", fmt.Errorf("secret reference %q has no recognised scheme; use {{local://%s}}, {{vault://...}} or {{api://...}}", ref, ref)
	}

	path := strings.TrimPrefix(ref, "local://")

	value, err := r.secrets.get(path)
	if err == nil {
		return value, nil
	}

	if !errors.Is(err, errStoreNotFound) {
		return "", err
	}

	if r.nonInteractive {
		return "", fmt.Errorf("secret %q not found in store", path)
	}

	fmt.Fprintf(os.Stderr, "ttrun: secret %q not found\n", path)

	value, err = readPassword(fmt.Sprintf("Enter secret for %s: ", path))
	if err != nil {
		return "", err
	}

	err = r.secrets.put(path, value)
	if err != nil {
		return "", err
	}

	return value, nil
}

// defaultAPIEndpointTemplate is used when neither the active profile nor
// the global config supplies one. It encodes the standard elephant pattern
// of "<api>.api.<base_host>" where base_host lives in Vault under a path
// derived from the profile's ${base_path} and ${vault_prefix} variables.
const defaultAPIEndpointTemplate = `https://${api}.api.{{vault://${base_path:secret/elephant-dev}/${vault_prefix}/env/base.base_host}}`

// resolveAPI handles {{api://name}} references. It first consults the
// active profile's APIEndpoints map for an explicit override; failing that
// it expands the configured api-endpoint-template (falling back to
// defaultAPIEndpointTemplate), substituting ${api} and the profile's
// variables, then interpolating any nested {{vault://...}} or
// {{local://...}} references in the template output.
//
// An optional URL-part suffix may be appended as {{api://name/part}}: the
// base URL is resolved as above and then parsed, returning the named part
// (scheme, host, hostname, port, path, user, password, query, fragment).
func (r *resolver) resolveAPI(ref string) (string, error) {
	rest := strings.TrimPrefix(ref, "api://")
	if rest == "" {
		return "", fmt.Errorf("invalid api reference %q: missing name", ref)
	}

	if strings.ContainsAny(rest, "{}") {
		return "", fmt.Errorf("invalid api reference %q: name may not contain '{' or '}'", ref)
	}

	name, part, _ := strings.Cut(rest, "/")

	if name == "" {
		return "", fmt.Errorf("invalid api reference %q: missing name", ref)
	}

	if strings.Contains(part, "/") {
		return "", fmt.Errorf("invalid api reference %q: only one URL part may be requested", ref)
	}

	base, err := r.resolveAPIBase(ref, name)
	if err != nil {
		return "", err
	}

	if part == "" {
		return base, nil
	}

	return apiURLPart(ref, base, part)
}

func (r *resolver) resolveAPIBase(ref, name string) (string, error) {
	if override, ok := r.cfg.APIEndpoints[name]; ok {
		return override, nil
	}

	if r.apiDepth >= 8 {
		return "", fmt.Errorf("api-endpoint-template recursion limit reached resolving %q", ref)
	}

	template := r.cfg.APIEndpointTemplate
	if template == "" {
		template = defaultAPIEndpointTemplate
	}

	vars := make(map[string]string, len(r.vars)+1)

	for k, v := range r.vars {
		vars[k] = v
	}

	vars["api"] = name

	substituted, err := substituteVars(template, vars)
	if err != nil {
		return "", fmt.Errorf("expand api-endpoint-template: %w", err)
	}

	r.apiDepth++
	defer func() { r.apiDepth-- }()

	return interpolate(substituted, r.resolve)
}

func apiURLPart(ref, rawURL, part string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("parse api url for %q: %w", ref, err)
	}

	switch part {
	case "scheme":
		return u.Scheme, nil
	case "host":
		return u.Host, nil
	case "hostname":
		return u.Hostname(), nil
	case "port":
		return u.Port(), nil
	case "path":
		return u.Path, nil
	case "user":
		if u.User == nil {
			return "", nil
		}

		return u.User.Username(), nil
	case "password":
		if u.User == nil {
			return "", nil
		}

		pw, _ := u.User.Password()

		return pw, nil
	case "query":
		return u.RawQuery, nil
	case "fragment":
		return u.Fragment, nil
	default:
		return "", fmt.Errorf("invalid api reference %q: unknown URL part %q (supported: scheme, host, hostname, port, path, user, password, query, fragment)", ref, part)
	}
}

type vaultRef struct {
	mount string
	path  string
	field string
}

func parseVaultRef(ref string) (vaultRef, error) {
	// vault://mount/path/to/secret.field
	trimmed := strings.TrimPrefix(ref, "vault://")

	slashIdx := strings.Index(trimmed, "/")
	if slashIdx == -1 {
		return vaultRef{}, fmt.Errorf("invalid vault reference %q: missing path", ref)
	}

	mount := trimmed[:slashIdx]
	rest := trimmed[slashIdx+1:]

	dotIdx := strings.LastIndex(rest, ".")
	if dotIdx == -1 {
		return vaultRef{}, fmt.Errorf("invalid vault reference %q: missing field (use path.field)", ref)
	}

	return vaultRef{
		mount: mount,
		path:  rest[:dotIdx],
		field: rest[dotIdx+1:],
	}, nil
}

func (r *resolver) vaultAddr() (string, error) {
	if addr := os.Getenv("VAULT_ADDR"); addr != "" {
		return addr, nil
	}

	if r.cfg.DefaultVaultAddr != "" {
		return r.cfg.DefaultVaultAddr, nil
	}

	return "", errors.New("VAULT_ADDR is not set and no default is configured\n" +
		"  Set it with: export VAULT_ADDR=https://your-vault.server\n" +
		"  Or configure a default: ttrun configure default-vault-addr https://your-vault.server")
}

// vaultCacheKey returns the cache.yaml key for a vault reference under a
// given Vault address. The form is "<host>/<mount>/<path>.<field>" so that
// caches from different vault servers don't collide.
func vaultCacheKey(addr, ref string) (string, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", fmt.Errorf("parse vault address: %w", err)
	}

	trimmed := strings.TrimPrefix(ref, "vault://")

	return u.Host + "/" + trimmed, nil
}

func (r *resolver) resolveVault(ref string) (string, error) {
	v, err := parseVaultRef(ref)
	if err != nil {
		return "", err
	}

	addr, err := r.vaultAddr()
	if err != nil {
		return "", err
	}

	// Check persistent cache before falling back to vault.
	if r.cfg.Cache {
		ck, err := vaultCacheKey(addr, ref)
		if err != nil {
			return "", err
		}

		cached, err := r.cache.get(ck)
		if err == nil {
			return cached, nil
		}

		if !errors.Is(err, errStoreNotFound) {
			return "", err
		}
	}

	cacheKey := v.mount + "/" + v.path

	fields, ok := r.vaultCache[cacheKey]
	if !ok {
		fields, err = vaultGet(v.mount, v.path, addr, r.verbose)
		if err != nil {
			return "", err
		}

		r.vaultCache[cacheKey] = fields
	}

	if r.cfg.Cache {
		for fieldName, fieldVal := range fields {
			ck, err := vaultCacheKey(addr, "vault://"+v.mount+"/"+v.path+"."+fieldName)
			if err != nil {
				return "", err
			}

			err = r.cache.put(ck, fieldVal)
			if err != nil {
				return "", fmt.Errorf("cache vault secret: %w", err)
			}
		}
	}

	value, ok := fields[v.field]
	if !ok {
		return "", fmt.Errorf("vault secret %s/%s has no field %q", v.mount, v.path, v.field)
	}

	return value, nil
}

func collectVaultRefs(entries []envEntry) []string {
	seen := make(map[string]struct{})
	var refs []string

	for _, e := range entries {
		rest := e.value

		for {
			i := strings.Index(rest, "{{")
			if i == -1 {
				break
			}

			rest = rest[i+2:]

			j := strings.Index(rest, "}}")
			if j == -1 {
				break
			}

			ref := rest[:j]
			rest = rest[j+2:]

			if !strings.HasPrefix(ref, "vault://") {
				continue
			}

			if _, ok := seen[ref]; ok {
				continue
			}

			seen[ref] = struct{}{}
			refs = append(refs, ref)
		}
	}

	return refs
}

func runPull(args []string, verbose bool, profileName string) error {
	envFile := "ttrun.env"

	if len(args) == 1 {
		envFile = args[0]
	} else if len(args) > 1 {
		return errors.New("usage: ttrun pull [envfile]")
	}

	ef, err := parseEnvFile(envFile)
	if err != nil {
		return err
	}

	cfg, vars, err := loadEffectiveConfig(resolveProfile(profileName, ef.profile))
	if err != nil {
		return err
	}

	entries, err := substituteEntryVars(ef.entries, vars)
	if err != nil {
		return err
	}

	refs := collectVaultRefs(entries)
	if len(refs) == 0 {
		fmt.Fprintln(os.Stderr, "no vault references found")
		return nil
	}

	r := newResolver(keyProvider(), cfg, vars, verbose)

	addr, err := r.vaultAddr()
	if err != nil {
		return err
	}

	// Group refs by mount/path to avoid duplicate vault calls
	type pathKey struct {
		mount string
		path  string
	}

	groups := make(map[pathKey][]vaultRef)

	for _, ref := range refs {
		v, err := parseVaultRef(ref)
		if err != nil {
			return err
		}

		pk := pathKey{mount: v.mount, path: v.path}
		groups[pk] = append(groups[pk], v)
	}

	var totalFields int

	for pk := range groups {
		fields, err := vaultGet(pk.mount, pk.path, addr, verbose)
		if err != nil {
			return err
		}

		for fieldName, fieldVal := range fields {
			ck, err := vaultCacheKey(addr, "vault://"+pk.mount+"/"+pk.path+"."+fieldName)
			if err != nil {
				return err
			}

			err = r.cache.put(ck, fieldVal)
			if err != nil {
				return fmt.Errorf("cache vault secret: %w", err)
			}

			totalFields++
		}
	}

	fmt.Fprintf(os.Stderr, "cached %d fields from %d vault paths\n", totalFields, len(groups))

	return nil
}

func vaultGet(mount, path, addr string, verbose bool) (map[string]string, error) {
	args := []string{"kv", "get", "-mount=" + mount, "-format=json", path}

	cmd := exec.Command("vault", args...)

	setupCmdEnv(cmd, verbose, []string{"VAULT_ADDR=" + addr})

	out, err := cmd.Output()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("vault kv get %s/%s: %s", mount, path, strings.TrimSpace(string(exitErr.Stderr)))
		}

		return nil, fmt.Errorf("vault kv get %s/%s: %w", mount, path, err)
	}

	var response struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}

	err = json.Unmarshal(out, &response)
	if err != nil {
		return nil, fmt.Errorf("parse vault response for %s/%s: %w", mount, path, err)
	}

	fields := make(map[string]string, len(response.Data.Data))

	for k, v := range response.Data.Data {
		fields[k] = fmt.Sprint(v)
	}

	return fields, nil
}

func resolveSecrets(entries []envEntry, r *resolver) ([]string, error) {
	var env []string

	for _, e := range entries {
		resolved, err := interpolate(e.value, r.resolve)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", e.key, err)
		}

		env = append(env, e.key+"="+resolved)
	}

	return env, nil
}

func readPassword(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)

	pw, err := term.ReadPassword(int(os.Stdin.Fd()))

	fmt.Fprintln(os.Stderr)

	if err != nil {
		return "", fmt.Errorf("read password: %w", err)
	}

	return string(pw), nil
}

func readLine() (string, error) {
	scanner := bufio.NewScanner(os.Stdin)

	if !scanner.Scan() {
		err := scanner.Err()
		if err != nil {
			return "", err
		}

		return "", errors.New("no input")
	}

	return scanner.Text(), nil
}

func execCommand(cmdArgs []string, env []string, verbose bool) error {
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	setupCmdEnv(cmd, verbose, env)

	err := cmd.Start()
	if err != nil {
		return fmt.Errorf("start command: %w", err)
	}

	sigCh := make(chan os.Signal, 1)

	signal.Notify(sigCh,
		syscall.SIGINT,
		syscall.SIGTERM,
		syscall.SIGHUP,
		syscall.SIGQUIT,
		syscall.SIGUSR1,
		syscall.SIGUSR2,
	)

	go func() {
		for sig := range sigCh {
			_ = cmd.Process.Signal(sig)
		}
	}()

	err = cmd.Wait()

	signal.Stop(sigCh)
	close(sigCh)

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}

		return fmt.Errorf("wait for command: %w", err)
	}

	return nil
}
