package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

type config struct {
	DefaultVaultAddr string `json:"default_vault_addr,omitempty"`
	Cache            bool   `json:"cache,omitempty"`
	Remote           string `json:"remote,omitempty"`
	Listen           string `json:"listen,omitempty"`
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
	VaultAddr string `yaml:"vault_addr,omitempty"`
	Cache     *bool  `yaml:"cache,omitempty"`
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

// resolveRemote returns the remote server address that should be used for
// this invocation. The --remote flag wins over the configured default. An
// explicit empty --remote="" disables a configured default for one run.
func resolveRemote(f flags) (string, error) {
	if f.RemoteSet {
		return f.Remote, nil
	}

	cfg, err := loadConfig()
	if err != nil {
		return "", err
	}

	return cfg.Remote, nil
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
	err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ttrun: %v\n", err)
		os.Exit(1)
	}
}

func storeDir() string {
	return filepath.Join(os.Getenv("HOME"), ".local", "share", "ttrun", "password-store")
}

type flags struct {
	Help      bool
	Verbose   bool
	Debug     bool
	Profile   string
	Serve     bool
	Listen    string
	ListenSet bool
	Remote    string
	RemoteSet bool
}

const usageText = `ttrun - run commands with secrets from pass and Vault

Usage:
  ttrun [options] [envfile] -- command [args...]
  ttrun --serve [--listen <addr>]
  ttrun set <secret-path>
  ttrun get <secret-path>
  ttrun ls [subfolder]
  ttrun pull [envfile]
  ttrun configure <key> <value>
  ttrun profile set <name> <key> <value>
  ttrun direnv [envfile]
  ttrun direnv hook

Options:
  -h, --help              Show this help message
  -v, --verbose           Print subprocess commands and show their stderr
  -d, --debug             Print resolved environment variables and exit
  -p, --profile <name>    Use a named profile for config overrides and variables
      --serve             Run as an SSH server that resolves env files for clients
      --listen <addr>     Address to listen on with --serve (default :22022)
      --remote <addr>     Resolve via a remote ttrun --serve instance. Empty
                          string disables a configured default for one run.

The env file (default: ttrun.env) contains KEY=VALUE lines where values
may reference secrets using {{pass://path/to/secret}} for pass or
{{vault://mount/path.field}} for Vault. Variables can be referenced with
${name} and are resolved from the active profile before secret interpolation.

When --remote is in effect (or 'remote' is configured), all env-file parsing,
profile resolution and secret interpolation happen on the server. The client
forwards the env file contents and runs the command with the resolved env.
Press Ctrl-C to re-resolve: if the env file has changed since the last
resolve, the child is restarted immediately with the new env; otherwise a
2 second grace period lets a second Ctrl-C exit instead.

Commands:
  set              Interactively store a secret in the local pass store
  get              Print a secret from the local pass store
  ls               List secrets in the local pass store
  pull             Pre-fetch and cache all vault secrets from the env file
  configure        Set a configuration value (e.g. default-vault-addr)
  profile set      Set a variable in a named profile
  direnv           Print export statements for use with direnv
  direnv hook      Print a direnv hook that enables use_ttrun

Configuration keys:
  default-vault-addr   Default Vault server address (used when VAULT_ADDR is not set)
  cache                Enable persistent caching of vault secrets (true/false)
  remote               Default remote address for --remote (host or host:port)
  listen               Default listen address for --serve (e.g. :22022)

Environment variables:
  TTRUN_PROFILE        Default profile (overridden by --profile, overrides env file front matter)
`

// parseFlags extracts global flags (-h, --help, -v, --verbose, -p, --profile)
// from args before the -- separator and returns the parsed flags and remaining args.
func parseFlags(args []string) (flags, []string) {
	var f flags

	var filtered []string

	pastSep := false

	for i := 0; i < len(args); i++ {
		arg := args[i]

		if arg == "--" {
			pastSep = true
			filtered = append(filtered, arg)

			continue
		}

		if !pastSep {
			if arg == "-h" || arg == "--help" {
				f.Help = true

				continue
			}

			if arg == "-v" || arg == "--verbose" {
				f.Verbose = true

				continue
			}

			if arg == "-d" || arg == "--debug" {
				f.Debug = true

				continue
			}

			if arg == "--profile" || arg == "-p" {
				i++
				if i < len(args) {
					f.Profile = args[i]
				}

				continue
			}

			if strings.HasPrefix(arg, "--profile=") {
				f.Profile = strings.TrimPrefix(arg, "--profile=")

				continue
			}

			if strings.HasPrefix(arg, "-p=") {
				f.Profile = strings.TrimPrefix(arg, "-p=")

				continue
			}

			if arg == "--serve" {
				f.Serve = true

				continue
			}

			if arg == "--listen" {
				i++
				if i < len(args) {
					f.Listen = args[i]
					f.ListenSet = true
				}

				continue
			}

			if strings.HasPrefix(arg, "--listen=") {
				f.Listen = strings.TrimPrefix(arg, "--listen=")
				f.ListenSet = true

				continue
			}

			if arg == "--remote" {
				i++
				if i < len(args) {
					f.Remote = args[i]
					f.RemoteSet = true
				}

				continue
			}

			if strings.HasPrefix(arg, "--remote=") {
				f.Remote = strings.TrimPrefix(arg, "--remote=")
				f.RemoteSet = true

				continue
			}
		}

		filtered = append(filtered, arg)
	}

	return f, filtered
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

func run() error {
	f, args := parseFlags(os.Args[1:])

	if f.Help {
		fmt.Print(usageText)
		return nil
	}

	if f.Serve {
		listen := f.Listen
		if !f.ListenSet {
			cfg, err := loadConfig()
			if err != nil {
				return err
			}

			listen = cfg.Listen
		}

		if listen == "" {
			listen = ":22022"
		}

		return runServe(listen, f.Verbose)
	}

	if len(args) >= 1 && args[0] == "set" {
		return runSet(args[1:], f.Verbose)
	}

	if len(args) >= 1 && args[0] == "configure" {
		return runConfigure(args[1:], f.Profile)
	}

	if len(args) >= 1 && args[0] == "profile" {
		return runProfile(args[1:])
	}

	if len(args) >= 1 && args[0] == "direnv" {
		return runDirenv(args[1:], f.Verbose, f.Profile)
	}

	if len(args) >= 1 && args[0] == "ls" {
		return runLs(args[1:], f.Verbose)
	}

	if len(args) >= 1 && args[0] == "get" {
		return runGet(args[1:], f.Verbose)
	}

	if len(args) >= 1 && args[0] == "pull" {
		return runPull(args[1:], f.Verbose, f.Profile)
	}

	var envFile string
	var cmdArgs []string

	if f.Debug {
		envFile = "ttrun.env"
		if len(args) > 0 {
			envFile = args[0]
		}
	} else {
		var err error

		envFile, cmdArgs, err = parseArgs(args)
		if err != nil {
			return err
		}
	}

	remote, err := resolveRemote(f)
	if err != nil {
		return err
	}

	if remote != "" {
		return runRemote(remote, envFile, cmdArgs, f.Profile, f.Verbose, f.Debug)
	}

	ef, err := parseEnvFile(envFile)
	if err != nil {
		return err
	}

	cfg, vars, err := loadEffectiveConfig(resolveProfile(f.Profile, ef.profile))
	if err != nil {
		return err
	}

	entries, err := substituteEntryVars(ef.entries, vars)
	if err != nil {
		return err
	}

	dir := storeDir()

	needsStore := hasPassRefs(entries) || (cfg.Cache && len(collectVaultRefs(entries)) > 0)
	if needsStore {
		err = ensureStore(dir, f.Verbose)
		if err != nil {
			return err
		}
	}

	resolver := newResolver(dir, cfg, f.Verbose)

	resolved, err := resolveSecrets(entries, resolver)
	if err != nil {
		return err
	}

	if f.Debug {
		for _, kv := range resolved {
			fmt.Println(kv)
		}

		return nil
	}

	return execCommand(cmdArgs, resolved, f.Verbose)
}

func runSet(args []string, verbose bool) error {
	if len(args) != 1 {
		return errors.New("usage: ttrun set <secret-path>")
	}

	dir := storeDir()

	err := ensureStore(dir, verbose)
	if err != nil {
		return err
	}

	return setSecret(args[0], dir, verbose)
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

func runLs(args []string, verbose bool) error {
	if len(args) > 1 {
		return errors.New("usage: ttrun ls [subfolder]")
	}

	dir := storeDir()

	passArgs := []string{"ls"}
	if len(args) == 1 {
		passArgs = append(passArgs, args[0])
	}

	cmd := passCmd(dir, verbose, passArgs...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("list secrets: %w", err)
	}

	return nil
}

func runGet(args []string, verbose bool) error {
	if len(args) != 1 {
		return errors.New("usage: ttrun get <secret-path>")
	}

	dir := storeDir()

	secret, err := passShow(dir, args[0], verbose)
	if err != nil {
		return fmt.Errorf("get secret %q: %w", args[0], err)
	}

	fmt.Println(secret)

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

	dir := storeDir()

	if hasPassRefs(entries) {
		err = ensureStore(dir, verbose)
		if err != nil {
			return err
		}
	}

	resolver := newResolver(dir, cfg, verbose)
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

func hasPassRefs(entries []envEntry) bool {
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

			if strings.HasPrefix(ref, "pass://") {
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

func parseArgs(args []string) (envFile string, cmdArgs []string, err error) {
	envFile = "ttrun.env"

	sepIdx := -1

	for i, arg := range args {
		if arg == "--" {
			sepIdx = i

			break
		}
	}

	if sepIdx == -1 {
		return "", nil, errors.New("missing '--' separator; usage: ttrun [envfile] -- command [args...]")
	}

	before := args[:sepIdx]
	after := args[sepIdx+1:]

	if len(before) > 1 {
		return "", nil, fmt.Errorf("too many arguments before '--': %v", before)
	}

	if len(before) == 1 {
		envFile = before[0]
	}

	if len(after) == 0 {
		return "", nil, errors.New("no command specified after '--'")
	}

	return envFile, after, nil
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
	passDir        string
	cfg            config
	vaultCache     map[string]map[string]string
	nonInteractive bool
	verbose        bool
}

func newResolver(passDir string, cfg config, verbose bool) *resolver {
	return &resolver{
		passDir:    passDir,
		cfg:        cfg,
		vaultCache: make(map[string]map[string]string),
		verbose:    verbose,
	}
}

func (r *resolver) resolve(ref string) (string, error) {
	if strings.HasPrefix(ref, "vault://") {
		return r.resolveVault(ref)
	}

	if !strings.HasPrefix(ref, "pass://") {
		return "", fmt.Errorf("secret reference %q uses deprecated format; update to {{pass://%s}}", ref, ref)
	}

	path := strings.TrimPrefix(ref, "pass://")

	if r.nonInteractive {
		secret, err := passShow(r.passDir, path, r.verbose)
		if err != nil {
			return "", fmt.Errorf("secret %q not found in store", path)
		}

		return secret, nil
	}

	return getOrCreateSecret(path, r.passDir, r.verbose)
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

func vaultCachePath(addr, ref string) (string, error) {
	u, err := url.Parse(addr)
	if err != nil {
		return "", fmt.Errorf("parse vault address: %w", err)
	}

	trimmed := strings.TrimPrefix(ref, "vault://")

	return "__cache/vault/" + u.Host + "/" + trimmed, nil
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

	// Check persistent pass cache before in-memory cache
	if r.cfg.Cache {
		cp, err := vaultCachePath(addr, ref)
		if err != nil {
			return "", err
		}

		cached, err := passShow(r.passDir, cp, r.verbose)
		if err == nil {
			return cached, nil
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

	// Persist all fields to pass cache
	if r.cfg.Cache {
		for fieldName, fieldVal := range fields {
			cp, err := vaultCachePath(addr, "vault://"+v.mount+"/"+v.path+"."+fieldName)
			if err != nil {
				return "", err
			}

			err = passInsert(r.passDir, cp, fieldVal, r.verbose)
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

	dir := storeDir()

	err = ensureStore(dir, verbose)
	if err != nil {
		return err
	}

	r := newResolver(dir, cfg, verbose)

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
			cp, err := vaultCachePath(addr, "vault://"+pk.mount+"/"+pk.path+"."+fieldName)
			if err != nil {
				return err
			}

			err = passInsert(dir, cp, fieldVal, verbose)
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

type gpgKey struct {
	fingerprint string
	uid         string
}

func listSecretKeys(verbose bool) ([]gpgKey, error) {
	cmd := exec.Command("gpg", "--list-secret-keys", "--with-colons")

	setupCmdEnv(cmd, verbose, nil)

	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list GPG secret keys: %w", err)
	}

	var keys []gpgKey

	var currentFpr string

	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Split(line, ":")

		switch fields[0] {
		case "fpr":
			if currentFpr == "" {
				currentFpr = fields[9]
			}
		case "uid":
			if currentFpr != "" {
				keys = append(keys, gpgKey{
					fingerprint: currentFpr,
					uid:         fields[9],
				})

				currentFpr = ""
			}
		case "sec":
			currentFpr = ""
		}
	}

	return keys, nil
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

func generateKey(verbose bool) (string, error) {
	passphrase, err := readPassword("Enter passphrase for new GPG key: ")
	if err != nil {
		return "", err
	}

	confirm, err := readPassword("Confirm passphrase: ")
	if err != nil {
		return "", err
	}

	if passphrase != confirm {
		return "", errors.New("passphrases do not match")
	}

	fmt.Fprintln(os.Stderr, "Generating a new GPG key for ttrun...")

	cmd := exec.Command("gpg", "--batch",
		"--pinentry-mode", "loopback",
		"--passphrase-fd", "0",
		"--quick-gen-key", "ttrun local secrets", "default", "default", "never")
	cmd.Stdin = strings.NewReader(passphrase)
	cmd.Stderr = os.Stderr

	logCmd(cmd, verbose, nil)

	err = cmd.Run()
	if err != nil {
		return "", fmt.Errorf("generate GPG key: %w", err)
	}

	keys, err := listSecretKeys(verbose)
	if err != nil {
		return "", err
	}

	for _, k := range keys {
		if k.uid == "ttrun local secrets" {
			return k.fingerprint, nil
		}
	}

	return "", errors.New("could not find newly generated GPG key")
}

func promptKey(verbose bool) (string, error) {
	keys, err := listSecretKeys(verbose)
	if err != nil {
		return "", err
	}

	if len(keys) == 0 {
		fmt.Fprintln(os.Stderr, "No GPG keys found on this system.")
		fmt.Fprint(os.Stderr, "Generate a new key for ttrun? [Y/n] ")

		answer, err := readLine()
		if err != nil {
			return "", fmt.Errorf("read response: %w", err)
		}

		answer = strings.TrimSpace(strings.ToLower(answer))
		if answer != "" && answer != "y" && answer != "yes" {
			return "", errors.New("cannot initialise store without a GPG key")
		}

		return generateKey(verbose)
	}

	if len(keys) == 1 {
		fmt.Fprintf(os.Stderr, "Found GPG key: %s\n", keys[0].uid)
		fmt.Fprint(os.Stderr, "Use this key for ttrun? [Y/n] ")

		answer, err := readLine()
		if err != nil {
			return "", fmt.Errorf("read response: %w", err)
		}

		answer = strings.TrimSpace(strings.ToLower(answer))
		if answer != "" && answer != "y" && answer != "yes" {
			return "", errors.New("cannot initialise store without a GPG key")
		}

		return keys[0].fingerprint, nil
	}

	fmt.Fprintln(os.Stderr, "Available GPG keys:")

	for i, k := range keys {
		fmt.Fprintf(os.Stderr, "  [%d] %s\n", i+1, k.uid)
	}

	fmt.Fprint(os.Stderr, "Select a key (number): ")

	answer, err := readLine()
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}

	var choice int

	_, err = fmt.Sscanf(strings.TrimSpace(answer), "%d", &choice)
	if err != nil || choice < 1 || choice > len(keys) {
		return "", fmt.Errorf("invalid selection: %q", answer)
	}

	return keys[choice-1].fingerprint, nil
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

func ensureStore(storeDir string, verbose bool) error {
	_, err := os.Stat(storeDir)
	if err == nil {
		return nil
	}

	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("check store directory: %w", err)
	}

	fmt.Fprintf(os.Stderr, "ttrun: initialising password store at %s\n", storeDir)

	gpgID, err := promptKey(verbose)
	if err != nil {
		return err
	}

	cmd := passCmd(storeDir, verbose, "init", gpgID)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr

	err = cmd.Run()
	if err != nil {
		return fmt.Errorf("initialise password store: %w", err)
	}

	return nil
}

func setSecret(path, storeDir string, verbose bool) error {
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

	return passInsert(storeDir, path, value, verbose)
}

func passInsert(storeDir, path, value string, verbose bool) error {
	cmd := passCmd(storeDir, verbose, "insert", "--multiline", "--force", path)
	cmd.Stdin = strings.NewReader(value + "\n")

	if !verbose {
		var stderr bytes.Buffer

		cmd.Stderr = &stderr

		err := cmd.Run()
		if err != nil {
			_, _ = os.Stderr.Write(stderr.Bytes())

			return fmt.Errorf("insert secret %q: %w", path, err)
		}

		return nil
	}

	err := cmd.Run()
	if err != nil {
		return fmt.Errorf("insert secret %q: %w", path, err)
	}

	return nil
}

func getOrCreateSecret(path, storeDir string, verbose bool) (string, error) {
	secret, err := passShow(storeDir, path, verbose)
	if err == nil {
		return secret, nil
	}

	fmt.Fprintf(os.Stderr, "ttrun: secret %q not found\n", path)

	value, err := readPassword(fmt.Sprintf("Enter secret for %s: ", path))
	if err != nil {
		return "", err
	}

	err = passInsert(storeDir, path, value, verbose)
	if err != nil {
		return "", err
	}

	return passShow(storeDir, path, verbose)
}

func passShow(storeDir, path string, verbose bool) (string, error) {
	cmd := passCmd(storeDir, verbose, "show", path)

	out, err := cmd.Output()
	if err != nil {
		return "", err
	}

	return strings.TrimRight(string(out), "\n"), nil
}

func passCmd(storeDir string, verbose bool, args ...string) *exec.Cmd {
	cmd := exec.Command("pass", args...)

	setupCmdEnv(cmd, verbose, []string{"PASSWORD_STORE_DIR=" + storeDir})

	return cmd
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
