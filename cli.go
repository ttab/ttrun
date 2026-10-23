package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"
)

const (
	flagVerbose = "verbose"
	flagProfile = "profile"
	flagRemote  = "remote"
	flagEnv     = "env"
	flagDebug   = "debug"
	flagListen  = "listen"
	flagClear   = "clear"
)

const ttrunUsageDescription = `Resolves env-file references like {{local://path}} (a value from the local
encrypted store at $XDG_CONFIG_HOME/ttrun/secrets.yaml) and
{{vault://mount/path.field}} (HashiCorp Vault), then runs the command with
the resolved environment.

When --remote is in effect, all resolution is deferred to a remote
'ttrun serve' instance over SSH; the local client never persists secrets.

The local encrypted store uses AES-256-GCM with a 32-byte key kept in the
OS keychain (service "se.tt.ttrun"). The key carries a yearly rotation
schedule and re-encrypts every value on rotation.`

// runSubcommandName is the hidden default subcommand that owns the run
// action. Using a real subcommand instead of just a root Action lets us
// have command-specific flags (-e, -d) without urfave-inheritance noise,
// and avoids urfave's eager subcommand dispatch swallowing user commands
// like 'ls' that happen to share names with subcommands.
const runSubcommandName = "run"

func newApp() *cli.Command {
	return &cli.Command{
		Name:           "ttrun",
		Usage:          "run commands with secrets from a local encrypted store and Vault",
		Description:    ttrunUsageDescription,
		DefaultCommand: runSubcommandName,
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:    flagVerbose,
				Aliases: []string{"v"},
				Usage:   "print subprocess commands and show their stderr",
			},
			&cli.StringFlag{
				Name:    flagProfile,
				Aliases: []string{"p"},
				Usage:   "use a named profile for config overrides and variables",
			},
			&cli.StringFlag{
				Name:  flagRemote,
				Usage: "resolve via a remote 'ttrun serve' instance (host[:port]); empty disables a configured default",
			},
			&cli.StringFlag{
				Name:    flagEnv,
				Aliases: []string{"e"},
				Usage:   "env file to read",
				Value:   "ttrun.env",
			},
			&cli.BoolFlag{
				Name:    flagDebug,
				Aliases: []string{"d"},
				Usage:   "print resolved environment variables and exit",
			},
		},
		Commands: []*cli.Command{
			runCommand(),
			serveCommand(),
			setCommand(),
			getCommand(),
			lsCommand(),
			pullCommand(),
			configureCommand(),
			profileCommand(),
			direnvCommand(),
		},
	}
}

func runCommand() *cli.Command {
	return &cli.Command{
		Name:      runSubcommandName,
		Hidden:    true,
		Usage:     "resolve env file and execute a command (default action)",
		ArgsUsage: "-- command [args...]",
		Action:    actionRun,
	}
}

func actionRun(_ context.Context, cmd *cli.Command) error {
	verbose := cmd.Bool(flagVerbose)
	profile := cmd.String(flagProfile)
	debug := cmd.Bool(flagDebug)
	envFile := cmd.String(flagEnv)
	cmdArgs := cmd.Args().Slice()

	remote, err := selectedRemote(cmd)
	if err != nil {
		return err
	}

	if remote != "" {
		return runRemote(remote, envFile, cmdArgs, profile, debug)
	}

	if !debug && len(cmdArgs) == 0 {
		return errors.New("no command specified; use 'ttrun -- command [args...]'")
	}

	ef, err := parseEnvFile(envFile)
	if err != nil {
		return err
	}

	cfg, vars, err := loadEffectiveConfig(resolveProfile(profile, ef.profile))
	if err != nil {
		return err
	}

	entries, err := substituteEntryVars(ef.entries, vars)
	if err != nil {
		return err
	}

	resolver := newResolver(keyProvider(), cfg, vars, verbose)

	resolved, err := resolveSecrets(entries, resolver)
	if err != nil {
		return err
	}

	if debug {
		for _, kv := range resolved {
			fmt.Println(kv)
		}

		return nil
	}

	return execCommand(cmdArgs, resolved, verbose)
}

func selectedRemote(cmd *cli.Command) (string, error) {
	if cmd.IsSet(flagRemote) {
		return cmd.String(flagRemote), nil
	}

	cfg, err := loadConfig()
	if err != nil {
		return "", err
	}

	return cfg.Remote, nil
}

func serveCommand() *cli.Command {
	return &cli.Command{
		Name:  "serve",
		Usage: "run as an SSH server that resolves env files for clients",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:  flagListen,
				Usage: "address to listen on",
			},
		},
		Action: func(_ context.Context, cmd *cli.Command) error {
			listen := cmd.String(flagListen)
			if !cmd.IsSet(flagListen) {
				cfg, err := loadConfig()
				if err != nil {
					return err
				}

				listen = cfg.Listen
			}

			if listen == "" {
				listen = ":22022"
			}

			return runServe(listen, cmd.Bool(flagVerbose))
		},
	}
}

func setCommand() *cli.Command {
	return &cli.Command{
		Name:      "set",
		Usage:     "interactively store a secret in the local encrypted store",
		ArgsUsage: "<secret-path>",
		Action: func(_ context.Context, cmd *cli.Command) error {
			return runSet(cmd.Args().Slice(), cmd.Bool(flagVerbose))
		},
	}
}

func getCommand() *cli.Command {
	return &cli.Command{
		Name:      "get",
		Usage:     "print a secret from the local encrypted store",
		ArgsUsage: "<secret-path>",
		Action: func(_ context.Context, cmd *cli.Command) error {
			return runGet(cmd.Args().Slice(), cmd.Bool(flagVerbose))
		},
	}
}

func lsCommand() *cli.Command {
	return &cli.Command{
		Name:      "ls",
		Usage:     "list secret names in the local encrypted store",
		ArgsUsage: "[prefix]",
		Action: func(_ context.Context, cmd *cli.Command) error {
			return runLs(cmd.Args().Slice(), cmd.Bool(flagVerbose))
		},
	}
}

func pullCommand() *cli.Command {
	return &cli.Command{
		Name:      "pull",
		Usage:     "pre-fetch and cache all vault secrets from the env file",
		ArgsUsage: "[envfile]",
		Action: func(_ context.Context, cmd *cli.Command) error {
			return runPull(cmd.Args().Slice(), cmd.Bool(flagVerbose), cmd.String(flagProfile))
		},
	}
}

func configureCommand() *cli.Command {
	return &cli.Command{
		Name:        "configure",
		Usage:       "set a configuration value",
		ArgsUsage:   "<key> <value>",
		Description: "Available keys: default-vault-addr, cache, remote, listen, api-endpoint-template.\nWith --profile=name, the change applies to that profile only.\n(remote and listen are global-only.)",
		Action: func(_ context.Context, cmd *cli.Command) error {
			profile := ""
			if cmd.IsSet(flagProfile) {
				profile = cmd.String(flagProfile)
			}

			return runConfigure(cmd.Args().Slice(), profile)
		},
	}
}

func profileCommand() *cli.Command {
	return &cli.Command{
		Name:  "profile",
		Usage: "manage profile variables",
		Commands: []*cli.Command{
			{
				Name:      "set",
				Usage:     "set a variable in a named profile",
				ArgsUsage: "<name> <key> <value>",
				Action: func(_ context.Context, cmd *cli.Command) error {
					args := append([]string{"set"}, cmd.Args().Slice()...)
					return runProfile(args)
				},
			},
			{
				Name:      "api-endpoint",
				Usage:     "set or clear a profile-scoped api:// endpoint override",
				ArgsUsage: "<profile> <api> <url>   (use --clear <profile> <api> to remove)",
				Flags: []cli.Flag{
					&cli.BoolFlag{
						Name:  flagClear,
						Usage: "remove the override for <profile> <api>",
					},
				},
				Action: func(_ context.Context, cmd *cli.Command) error {
					return runProfileAPIEndpoint(cmd.Args().Slice(), cmd.Bool(flagClear))
				},
			},
		},
	}
}

func direnvCommand() *cli.Command {
	return &cli.Command{
		Name:      "direnv",
		Usage:     "print export statements for use with direnv",
		ArgsUsage: "[envfile]",
		Action: func(_ context.Context, cmd *cli.Command) error {
			return runDirenv(cmd.Args().Slice(), cmd.Bool(flagVerbose), cmd.String(flagProfile))
		},
		Commands: []*cli.Command{
			{
				Name:  "hook",
				Usage: "print a direnv hook that enables use_ttrun",
				Action: func(_ context.Context, _ *cli.Command) error {
					return runDirenvHook()
				},
			},
		},
	}
}

// knownSubcommandNames lists the top-level subcommand names so we can
// detect whether the user is invoking a subcommand vs the default run
// action when inserting the synthetic 'run' token.
var knownSubcommandNames = map[string]bool{
	"run":       true,
	"serve":     true,
	"set":       true,
	"get":       true,
	"ls":        true,
	"pull":      true,
	"configure": true,
	"profile":   true,
	"direnv":    true,
	"help":      true,
}

// rewriteArgsForRun inserts the hidden "run" subcommand into argv when the
// user's invocation belongs to the default run action. Without this, urfave
// would dispatch to a subcommand whose name happens to match the first
// positional after '--' (e.g. "ttrun -- ls -la" would be routed to the
// 'ls' subcommand). The presence of '--' is the unambiguous signal.
func rewriteArgsForRun(orig []string) []string {
	if len(orig) < 2 {
		return orig
	}

	if !slices.Contains(orig[1:], "--") {
		return orig
	}

	// If the user explicitly typed a known subcommand before '--', leave
	// the args alone (e.g. "ttrun set -- name").
	for _, a := range orig[1:] {
		if a == "--" {
			break
		}

		if strings.HasPrefix(a, "-") {
			continue
		}

		if knownSubcommandNames[a] {
			return orig
		}

		break
	}

	out := make([]string, 0, len(orig)+1)
	out = append(out, orig[0], runSubcommandName)
	out = append(out, orig[1:]...)

	return out
}

func runMain() error {
	args := rewriteArgsForRun(os.Args)
	return newApp().Run(context.Background(), args)
}
