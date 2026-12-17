package main

import (
	"context"
	"testing"

	"github.com/ttab/ttrun/resolve"
	"github.com/urfave/cli/v3"
)

// runRecord captures the state of the command tree at action time so tests
// can assert flag and arg parsing without actually executing actions.
type runRecord struct {
	verbose  bool
	profile  string
	remote   string
	remoteOK bool
	envFile  string
	debug    bool
	cmdArgs  []string

	subcommand     string
	subcommandArgs []string
}

// runWithRecorder builds the app, swaps every action with a recorder, and
// runs the given argv against it. It returns what would have been parsed.
func runWithRecorder(t *testing.T, argv []string) (runRecord, error) {
	t.Helper()

	var rec runRecord

	runRecorder := func(_ context.Context, cmd *cli.Command) error {
		rec.verbose = cmd.Bool(flagVerbose)
		rec.profile = cmd.String(flagProfile)
		rec.remote = cmd.String(flagRemote)
		rec.remoteOK = cmd.IsSet(flagRemote)
		rec.envFile = cmd.String(flagEnv)
		rec.debug = cmd.Bool(flagDebug)
		rec.cmdArgs = append([]string(nil), cmd.Args().Slice()...)

		return nil
	}

	subRecord := func(name string) cli.ActionFunc {
		return func(_ context.Context, cmd *cli.Command) error {
			rec.subcommand = name

			rec.subcommandArgs = append([]string(nil), cmd.Args().Slice()...)
			rec.verbose = cmd.Bool(flagVerbose)
			rec.profile = cmd.String(flagProfile)
			rec.envFile = cmd.String(flagEnv)

			return nil
		}
	}

	app := newApp()

	for _, sub := range app.Commands {
		name := sub.Name

		if name == runSubcommandName {
			sub.Action = runRecorder

			continue
		}

		sub.Action = subRecord(name)

		for _, child := range sub.Commands {
			child.Action = subRecord(name + " " + child.Name)
		}
	}

	rewritten := rewriteArgsForRun(append([]string{"ttrun"}, argv...))

	err := app.Run(context.Background(), rewritten)

	return rec, err //nolint:wrapcheck
}

func TestCLIParse(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want runRecord
	}{
		{
			name: "default action no flags",
			args: []string{"--", "echo"},
			want: runRecord{envFile: "ttrun.env", cmdArgs: []string{"echo"}},
		},
		{
			name: "verbose short flag",
			args: []string{"-v", "--", "echo"},
			want: runRecord{verbose: true, envFile: "ttrun.env", cmdArgs: []string{"echo"}},
		},
		{
			name: "envfile flag",
			args: []string{"-e", "foo.env", "--", "echo"},
			want: runRecord{envFile: "foo.env", cmdArgs: []string{"echo"}},
		},
		{
			name: "envfile flag equal form",
			args: []string{"--env=foo.env", "--", "echo"},
			want: runRecord{envFile: "foo.env", cmdArgs: []string{"echo"}},
		},
		{
			name: "profile and remote",
			args: []string{"-p", "staging", "--remote=host:22022", "--", "echo"},
			want: runRecord{
				profile:  "staging",
				remote:   "host:22022",
				remoteOK: true,
				envFile:  "ttrun.env",
				cmdArgs:  []string{"echo"},
			},
		},
		{
			name: "remote empty disables default",
			args: []string{"--remote=", "--", "echo"},
			want: runRecord{remote: "", remoteOK: true, envFile: "ttrun.env", cmdArgs: []string{"echo"}},
		},
		{
			name: "debug without command",
			args: []string{"-d"},
			want: runRecord{debug: true, envFile: "ttrun.env"},
		},
		{
			name: "debug with envfile and no command",
			args: []string{"-d", "-e", "foo.env"},
			want: runRecord{debug: true, envFile: "foo.env"},
		},
		{
			name: "command flags after -- preserved",
			args: []string{"--", "ls", "-la"},
			want: runRecord{envFile: "ttrun.env", cmdArgs: []string{"ls", "-la"}},
		},
		{
			name: "set subcommand",
			args: []string{"set", "external/key"},
			want: runRecord{envFile: "ttrun.env", subcommand: "set", subcommandArgs: []string{"external/key"}},
		},
		{
			name: "ls subcommand with prefix",
			args: []string{"ls", "external"},
			want: runRecord{envFile: "ttrun.env", subcommand: "ls", subcommandArgs: []string{"external"}},
		},
		{
			name: "configure with persistent --profile",
			args: []string{"-p", "staging", "configure", "cache", "true"},
			want: runRecord{
				profile:        "staging",
				envFile:        "ttrun.env",
				subcommand:     "configure",
				subcommandArgs: []string{"cache", "true"},
			},
		},
		{
			name: "profile set",
			args: []string{"profile", "set", "customer0", "some_var", "hello"},
			want: runRecord{
				envFile:        "ttrun.env",
				subcommand:     "profile set",
				subcommandArgs: []string{"customer0", "some_var", "hello"},
			},
		},
		{
			name: "direnv default action",
			args: []string{"direnv", "myapp.env"},
			want: runRecord{envFile: "ttrun.env", subcommand: "direnv", subcommandArgs: []string{"myapp.env"}},
		},
		{
			name: "direnv hook",
			args: []string{"direnv", "hook"},
			want: runRecord{envFile: "ttrun.env", subcommand: "direnv hook"},
		},
		{
			name: "serve",
			args: []string{"serve"},
			want: runRecord{envFile: "ttrun.env", subcommand: "serve"},
		},
		{
			name: "export",
			args: []string{"export", "-a", "-r", "ssh-ed25519 AAAA", "setup.age"},
			want: runRecord{envFile: "ttrun.env", subcommand: "export", subcommandArgs: []string{"setup.age"}},
		},
		{
			name: "import",
			args: []string{"import", "-i", "key", "--overwrite", "setup.age"},
			want: runRecord{envFile: "ttrun.env", subcommand: "import", subcommandArgs: []string{"setup.age"}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := runWithRecorder(t, tt.args)
			if err != nil {
				t.Fatalf("run: %v", err)
			}

			if got.verbose != tt.want.verbose {
				t.Errorf("verbose = %v, want %v", got.verbose, tt.want.verbose)
			}

			if got.profile != tt.want.profile {
				t.Errorf("profile = %q, want %q", got.profile, tt.want.profile)
			}

			if got.remote != tt.want.remote || got.remoteOK != tt.want.remoteOK {
				t.Errorf("remote = %q (set=%v), want %q (set=%v)",
					got.remote, got.remoteOK, tt.want.remote, tt.want.remoteOK)
			}

			if got.envFile != tt.want.envFile {
				t.Errorf("envFile = %q, want %q", got.envFile, tt.want.envFile)
			}

			if got.debug != tt.want.debug {
				t.Errorf("debug = %v, want %v", got.debug, tt.want.debug)
			}

			if got.subcommand != tt.want.subcommand {
				t.Errorf("subcommand = %q, want %q", got.subcommand, tt.want.subcommand)
			}

			assertSliceEq(t, "cmdArgs", got.cmdArgs, tt.want.cmdArgs)
			assertSliceEq(t, "subcommandArgs", got.subcommandArgs, tt.want.subcommandArgs)
		})
	}
}

func assertSliceEq(t *testing.T, label string, got, want []string) {
	t.Helper()

	if len(got) != len(want) {
		t.Errorf("%s = %v, want %v", label, got, want)

		return
	}

	for i := range got {
		if got[i] != want[i] {
			t.Errorf("%s[%d] = %q, want %q", label, i, got[i], want[i])
		}
	}
}

func TestHostnameFromSSHVersion(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "server", in: "SSH-2.0-ttrun-server_laptop.local", want: "laptop.local"},
		{name: "client", in: "SSH-2.0-ttrun-client_devhost", want: "devhost"},
		{name: "no underscore", in: "SSH-2.0-OpenSSH_8.9", want: "8.9"},
		{name: "no prefix at all", in: "garbage", want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hostnameFromSSHVersion([]byte(tt.in))
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSanitiseHostname(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"laptop.local", "laptop.local"},
		{"dev-host_1", "dev-host_1"},
		{"with space", "withspace"},
		{"weird/$&", "weird"},
		{"", "unknown"},
		{"!!!", "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got := sanitiseHostname(tt.in)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEnsureRemotePort(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "host only", in: "example.com", want: "example.com:22022"},
		{name: "host with port", in: "example.com:2222", want: "example.com:2222"},
		{name: "host with default port stays explicit", in: "example.com:22022", want: "example.com:22022"},
		{name: "ipv4 with port", in: "127.0.0.1:9000", want: "127.0.0.1:9000"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ensureRemotePort(tt.in)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestShellQuote(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "simple value",
			input: "hello",
			want:  "'hello'",
		},
		{
			name:  "value with spaces",
			input: "hello world",
			want:  "'hello world'",
		},
		{
			name:  "value with single quotes",
			input: "it's here",
			want:  "'it'\\''s here'",
		},
		{
			name:  "value with double quotes",
			input: `say "hi"`,
			want:  `'say "hi"'`,
		},
		{
			name:  "empty value",
			input: "",
			want:  "''",
		},
		{
			name:  "value with special chars",
			input: "a$b`c\\d",
			want:  "'a$b`c\\d'",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shellQuote(tt.input)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRunProfileAPIEndpoint(t *testing.T) {
	t.Run("set then clear round-trips", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())

		err := runProfileAPIEndpoint([]string{"stage", "repository", "http://localhost:1080"}, false)
		if err != nil {
			t.Fatalf("set: %v", err)
		}

		profiles, err := resolve.LoadProfiles()
		if err != nil {
			t.Fatalf("load: %v", err)
		}

		got := profiles["stage"].Config.APIEndpoints["repository"]
		if got != "http://localhost:1080" {
			t.Errorf("got %q, want %q", got, "http://localhost:1080")
		}

		err = runProfileAPIEndpoint([]string{"stage", "repository"}, true)
		if err != nil {
			t.Fatalf("clear: %v", err)
		}

		profiles, err = resolve.LoadProfiles()
		if err != nil {
			t.Fatalf("load after clear: %v", err)
		}

		if _, ok := profiles["stage"].Config.APIEndpoints["repository"]; ok {
			t.Error("expected override to be cleared")
		}
	})

	t.Run("clear errors when no override exists", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())

		err := runProfileAPIEndpoint([]string{"stage", "missing"}, true)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("set rejects wrong arg count", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())

		err := runProfileAPIEndpoint([]string{"stage", "repository"}, false)
		if err == nil {
			t.Fatal("expected usage error, got nil")
		}
	})

	t.Run("set rejects invalid api name", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())

		err := runProfileAPIEndpoint([]string{"stage", "bad/name", "http://x"}, false)
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})
}
