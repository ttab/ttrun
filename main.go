package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strings"
	"syscall"

	"github.com/ttab/ttrun/internal/store"
	"github.com/ttab/ttrun/resolve"
	"golang.org/x/term"
)

func main() {
	err := runMain()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ttrun: %v\n", err)
		os.Exit(1)
	}
}

func logCmd(cmd *exec.Cmd, verbose bool, extraEnv []string) {
	if !verbose {
		return
	}

	parts := slices.Concat(extraEnv, cmd.Args)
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

	secrets := store.New(store.SecretsPath(), store.KeyProvider())

	return secrets.Put(path, value)
}

func runConfigure(args []string, profileName string) error {
	if len(args) != 2 {
		return errors.New("usage: ttrun configure <key> <value>")
	}

	if profileName != "" {
		return configureProfile(profileName, args[0], args[1])
	}

	cfg, err := resolve.LoadConfig()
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

	return resolve.SaveConfig(cfg)
}

func configureProfile(profileName, key, value string) error {
	profiles, err := resolve.LoadProfiles()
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

	return resolve.SaveProfiles(profiles)
}

func runProfile(args []string) error {
	if len(args) < 1 || args[0] != "set" {
		return errors.New("usage: ttrun profile set <name> <key> <value>")
	}

	if len(args) != 4 {
		return errors.New("usage: ttrun profile set <name> <key> <value>")
	}

	name, key, value := args[1], args[2], args[3]

	profiles, err := resolve.LoadProfiles()
	if err != nil {
		return err
	}

	p := profiles[name]
	if p.Variables == nil {
		p.Variables = make(map[string]string)
	}

	p.Variables[key] = value
	profiles[name] = p

	return resolve.SaveProfiles(profiles)
}

// runProfileAPIEndpoint sets or clears a per-profile api:// override. With
// remove=true the override is removed; otherwise args are <profile> <api>
// <url> and the override is recorded.
func runProfileAPIEndpoint(args []string, remove bool) error {
	if remove {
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

	profiles, err := resolve.LoadProfiles()
	if err != nil {
		return err
	}

	p := profiles[name]

	if remove {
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

	return resolve.SaveProfiles(profiles)
}

func runLs(args []string, _ bool) error {
	if len(args) > 1 {
		return errors.New("usage: ttrun ls [prefix]")
	}

	prefix := ""
	if len(args) == 1 {
		prefix = args[0]
	}

	secrets := store.New(store.SecretsPath(), store.KeyProvider())

	names, err := secrets.List(prefix)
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

	secrets := store.New(store.SecretsPath(), store.KeyProvider())

	value, err := secrets.Get(args[0])
	if errors.Is(err, store.ErrNotFound) {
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

	env, err := loadEnvFile(envFile, profileName, verbose)
	if err != nil {
		return err
	}

	ctx := context.Background()

	for _, e := range env.Entries {
		resolved, err := env.ResolveEntry(ctx, e)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ttrun direnv: skipping %s: %v\n", e.Key, err)

			continue
		}

		fmt.Printf("export %s=%s\n", resolved.Name, shellQuote(resolved.Value))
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

func runPull(args []string, verbose bool, profileName string) error {
	envFile := "ttrun.env"

	if len(args) == 1 {
		envFile = args[0]
	} else if len(args) > 1 {
		return errors.New("usage: ttrun pull [envfile]")
	}

	env, err := loadEnvFile(envFile, profileName, verbose)
	if err != nil {
		return err
	}

	fields, paths, err := env.Pull(context.Background())
	if err != nil {
		return err
	}

	if paths == 0 {
		fmt.Fprintln(os.Stderr, "no vault references found")

		return nil
	}

	fmt.Fprintf(os.Stderr, "cached %d fields from %d vault paths\n", fields, paths)

	return nil
}

// loadEnvFile reads an env file and loads it under its effective profile.
// Missing local:// secrets are prompted for.
func loadEnvFile(path, profileName string, verbose bool) (*resolve.Env, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("open env file: %w", err)
	}

	opts := []resolve.Option{
		resolve.WithWarnings(os.Stderr),
		resolve.WithPrompt(promptSecret),
	}

	if verbose {
		opts = append(opts, resolve.WithTrace(os.Stderr))
	}

	return resolve.Load(data, profileName, opts...)
}

// promptSecret asks on the terminal for a local:// secret that is missing
// from the store.
func promptSecret(path string) (string, error) {
	fmt.Fprintf(os.Stderr, "ttrun: secret %q not found\n", path)

	return readPassword(fmt.Sprintf("Enter secret for %s: ", path))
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
			return "", fmt.Errorf("read stdin: %w", err)
		}

		return "", errors.New("no input")
	}

	return scanner.Text(), nil
}

func execCommand(cmdArgs []string, env []string, verbose bool) error {
	cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...) //nolint:gosec // running the given command is the point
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
		if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
			os.Exit(exitErr.ExitCode())
		}

		return fmt.Errorf("wait for command: %w", err)
	}

	return nil
}
