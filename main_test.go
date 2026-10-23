package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

	return rec, err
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
			want: runRecord{profile: "staging", remote: "host:22022", remoteOK: true, envFile: "ttrun.env", cmdArgs: []string{"echo"}},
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
			want: runRecord{profile: "staging", envFile: "ttrun.env", subcommand: "configure", subcommandArgs: []string{"cache", "true"}},
		},
		{
			name: "profile set",
			args: []string{"profile", "set", "customer0", "some_var", "hello"},
			want: runRecord{envFile: "ttrun.env", subcommand: "profile set", subcommandArgs: []string{"customer0", "some_var", "hello"}},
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

func TestParseEnvFile(t *testing.T) {
	tests := []struct {
		name        string
		content     string
		want        []envEntry
		wantProfile string
		wantErr     bool
	}{
		{
			name:    "normal lines",
			content: "FOO=bar\nBAZ=qux\n",
			want: []envEntry{
				{key: "FOO", value: "bar"},
				{key: "BAZ", value: "qux"},
			},
		},
		{
			name:    "comments and blank lines",
			content: "# comment\n\nFOO=bar\n  # indented comment\n\n",
			want: []envEntry{
				{key: "FOO", value: "bar"},
			},
		},
		{
			name:    "equals in value",
			content: "DB_URL=postgres://user:p=w@host/db\n",
			want: []envEntry{
				{key: "DB_URL", value: "postgres://user:p=w@host/db"},
			},
		},
		{
			name:    "template in value",
			content: "SECRET={{path/to/secret}}\n",
			want: []envEntry{
				{key: "SECRET", value: "{{path/to/secret}}"},
			},
		},
		{
			name:    "malformed line",
			content: "NOEQUALS\n",
			wantErr: true,
		},
		{
			name:    "empty file",
			content: "",
			want:    nil,
		},
		{
			name:        "front matter with profile",
			content:     "profile: staging\n---\nFOO=bar\n",
			wantProfile: "staging",
			want: []envEntry{
				{key: "FOO", value: "bar"},
			},
		},
		{
			name:    "front matter with no profile",
			content: "other: value\n---\nFOO=bar\n",
			want: []envEntry{
				{key: "FOO", value: "bar"},
			},
		},
		{
			name:        "front matter only",
			content:     "profile: prod\n---\n",
			wantProfile: "prod",
			want:        nil,
		},
		{
			name:    "no front matter separator",
			content: "FOO=bar\n",
			want: []envEntry{
				{key: "FOO", value: "bar"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "test.env")

			err := os.WriteFile(path, []byte(tt.content), 0o644)
			if err != nil {
				t.Fatalf("write test file: %v", err)
			}

			got, err := parseEnvFile(path)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got.profile != tt.wantProfile {
				t.Errorf("profile = %q, want %q", got.profile, tt.wantProfile)
			}

			if len(got.entries) != len(tt.want) {
				t.Fatalf("got %d entries, want %d", len(got.entries), len(tt.want))
			}

			for i := range got.entries {
				if got.entries[i] != tt.want[i] {
					t.Errorf("entry[%d] = %+v, want %+v", i, got.entries[i], tt.want[i])
				}
			}
		})
	}
}

func TestVaultAddr(t *testing.T) {
	tests := []struct {
		name    string
		envAddr string
		cfgAddr string
		want    string
		wantErr bool
	}{
		{
			name:    "from environment",
			envAddr: "https://env.vault",
			cfgAddr: "https://cfg.vault",
			want:    "https://env.vault",
		},
		{
			name:    "from config",
			cfgAddr: "https://cfg.vault",
			want:    "https://cfg.vault",
		},
		{
			name:    "neither set",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("VAULT_ADDR", tt.envAddr)

			r := newResolver(stubKeyFn(t), config{DefaultVaultAddr: tt.cfgAddr}, nil, false)

			got, err := r.vaultAddr()
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseVaultRef(t *testing.T) {
	tests := []struct {
		name    string
		ref     string
		want    vaultRef
		wantErr bool
	}{
		{
			name: "standard ref",
			ref:  "vault://ele000-stage/services/docbrowser/credentials.client_id",
			want: vaultRef{
				mount: "ele000-stage",
				path:  "services/docbrowser/credentials",
				field: "client_id",
			},
		},
		{
			name: "dot in path",
			ref:  "vault://mount/path/secret.name.field",
			want: vaultRef{
				mount: "mount",
				path:  "path/secret.name",
				field: "field",
			},
		},
		{
			name:    "missing path",
			ref:     "vault://mount",
			wantErr: true,
		},
		{
			name:    "missing field",
			ref:     "vault://mount/path/secret",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseVaultRef(tt.ref)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestHasLocalRefs(t *testing.T) {
	tests := []struct {
		name    string
		entries []envEntry
		want    bool
	}{
		{
			name:    "no refs",
			entries: []envEntry{{key: "A", value: "plain"}},
			want:    false,
		},
		{
			name:    "local ref",
			entries: []envEntry{{key: "A", value: "{{local://secret/path}}"}},
			want:    true,
		},
		{
			name:    "vault ref only",
			entries: []envEntry{{key: "A", value: "{{vault://mount/path.field}}"}},
			want:    false,
		},
		{
			name: "mixed refs",
			entries: []envEntry{
				{key: "A", value: "{{vault://mount/path.field}}"},
				{key: "B", value: "{{local://secret/path}}"},
			},
			want: true,
		},
		{
			name:    "bare path not detected as local",
			entries: []envEntry{{key: "A", value: "{{secret/path}}"}},
			want:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := hasLocalRefs(tt.entries)
			if got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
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

func TestInterpolate(t *testing.T) {
	mockResolve := func(path string) (string, error) {
		return "SECRET(" + path + ")", nil
	}

	tests := []struct {
		name    string
		value   string
		want    string
		wantErr bool
	}{
		{
			name:  "no templates",
			value: "plain-value",
			want:  "plain-value",
		},
		{
			name:  "single template",
			value: "{{secret/path}}",
			want:  "SECRET(secret/path)",
		},
		{
			name:  "template with surrounding text",
			value: "prefix-{{secret/path}}-suffix",
			want:  "prefix-SECRET(secret/path)-suffix",
		},
		{
			name:  "multiple templates",
			value: "{{a}}-{{b}}",
			want:  "SECRET(a)-SECRET(b)",
		},
		{
			name:    "unclosed template",
			value:   "{{unclosed",
			wantErr: true,
		},
		{
			name:  "empty value",
			value: "",
			want:  "",
		},
		{
			name:  "literal braces without double",
			value: "{single}",
			want:  "{single}",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := interpolate(tt.value, mockResolve)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestVaultCacheKey(t *testing.T) {
	tests := []struct {
		name    string
		addr    string
		ref     string
		want    string
		wantErr bool
	}{
		{
			name: "standard https",
			addr: "https://vault.example.com",
			ref:  "vault://secret/myapp/creds.password",
			want: "vault.example.com/secret/myapp/creds.password",
		},
		{
			name: "with port",
			addr: "https://vault.example.com:8200",
			ref:  "vault://mount/path.field",
			want: "vault.example.com:8200/mount/path.field",
		},
		{
			name: "http address",
			addr: "http://localhost:8200",
			ref:  "vault://kv/data.key",
			want: "localhost:8200/kv/data.key",
		},
		{
			name:    "invalid addr",
			addr:    "://bad",
			ref:     "vault://mount/path.field",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := vaultCacheKey(tt.addr, tt.ref)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCollectVaultRefs(t *testing.T) {
	tests := []struct {
		name    string
		entries []envEntry
		want    []string
	}{
		{
			name:    "no refs",
			entries: []envEntry{{key: "A", value: "plain"}},
			want:    nil,
		},
		{
			name:    "local ref only",
			entries: []envEntry{{key: "A", value: "{{local://secret/path}}"}},
			want:    nil,
		},
		{
			name: "single vault ref",
			entries: []envEntry{
				{key: "A", value: "{{vault://mount/path.field}}"},
			},
			want: []string{"vault://mount/path.field"},
		},
		{
			name: "multiple unique refs",
			entries: []envEntry{
				{key: "A", value: "{{vault://m/p.f1}}"},
				{key: "B", value: "{{vault://m/p.f2}}"},
			},
			want: []string{"vault://m/p.f1", "vault://m/p.f2"},
		},
		{
			name: "deduplicates",
			entries: []envEntry{
				{key: "A", value: "{{vault://m/p.f}}"},
				{key: "B", value: "{{vault://m/p.f}}"},
			},
			want: []string{"vault://m/p.f"},
		},
		{
			name: "mixed refs",
			entries: []envEntry{
				{key: "A", value: "{{local://secret/local}}"},
				{key: "B", value: "{{vault://m/p.f}}"},
				{key: "C", value: "prefix-{{vault://m2/p2.f2}}-suffix"},
			},
			want: []string{"vault://m/p.f", "vault://m2/p2.f2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := collectVaultRefs(tt.entries)

			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}

			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("ref[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestSubstituteVars(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		vars    map[string]string
		want    string
		wantErr bool
	}{
		{
			name:  "no variables",
			value: "plain-value",
			vars:  map[string]string{"foo": "bar"},
			want:  "plain-value",
		},
		{
			name:  "single variable",
			value: "${env}",
			vars:  map[string]string{"env": "staging"},
			want:  "staging",
		},
		{
			name:  "variable with surrounding text",
			value: "prefix-${env}-suffix",
			vars:  map[string]string{"env": "prod"},
			want:  "prefix-prod-suffix",
		},
		{
			name:  "multiple variables",
			value: "${a}-${b}",
			vars:  map[string]string{"a": "x", "b": "y"},
			want:  "x-y",
		},
		{
			name:    "undefined variable",
			value:   "${missing}",
			vars:    map[string]string{},
			wantErr: true,
		},
		{
			name:    "unclosed variable",
			value:   "${unclosed",
			vars:    map[string]string{},
			wantErr: true,
		},
		{
			name:  "empty vars no placeholders",
			value: "plain",
			vars:  map[string]string{},
			want:  "plain",
		},
		{
			name:  "variable inside template ref",
			value: "{{local://${env}/secret}}",
			vars:  map[string]string{"env": "staging"},
			want:  "{{local://staging/secret}}",
		},
		{
			name:  "literal single dollar",
			value: "$notavar",
			vars:  map[string]string{},
			want:  "$notavar",
		},
		{
			name:  "default used when undefined",
			value: "${missing:fallback}",
			vars:  map[string]string{},
			want:  "fallback",
		},
		{
			name:  "default ignored when defined",
			value: "${env:fallback}",
			vars:  map[string]string{"env": "staging"},
			want:  "staging",
		},
		{
			name:  "empty default",
			value: "${missing:}",
			vars:  map[string]string{},
			want:  "",
		},
		{
			name:  "quoted default",
			value: `${missing:"hello world"}`,
			vars:  map[string]string{},
			want:  "hello world",
		},
		{
			name:  "quoted default with escaped quotes",
			value: `${missing:"This \"should\" be enough {}"}`,
			vars:  map[string]string{},
			want:  `This "should" be enough {}`,
		},
		{
			name:  "quoted default with braces",
			value: `${missing:"a}b"}`,
			vars:  map[string]string{},
			want:  "a}b",
		},
		{
			name:  "numeric default",
			value: "${count:0}",
			vars:  map[string]string{},
			want:  "0",
		},
		{
			name:  "default with surrounding text",
			value: "prefix-${missing:val}-suffix",
			vars:  map[string]string{},
			want:  "prefix-val-suffix",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := substituteVars(tt.value, tt.vars)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSubstituteEntryVars(t *testing.T) {
	t.Run("nil vars errors on variable ref", func(t *testing.T) {
		entries := []envEntry{{key: "A", value: "${foo}"}}

		_, err := substituteEntryVars(entries, nil)
		if err == nil {
			t.Fatal("expected error for undefined variable with nil vars")
		}
	})

	t.Run("nil vars passes through plain values", func(t *testing.T) {
		entries := []envEntry{{key: "A", value: "plain"}}

		got, err := substituteEntryVars(entries, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got[0].value != "plain" {
			t.Errorf("expected passthrough, got %q", got[0].value)
		}
	})

	t.Run("substitutes with vars", func(t *testing.T) {
		entries := []envEntry{
			{key: "A", value: "${env}-value"},
			{key: "B", value: "plain"},
		}
		vars := map[string]string{"env": "staging"}

		got, err := substituteEntryVars(entries, vars)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		if got[0].value != "staging-value" {
			t.Errorf("got %q, want %q", got[0].value, "staging-value")
		}

		if got[1].value != "plain" {
			t.Errorf("got %q, want %q", got[1].value, "plain")
		}
	})
}

func TestResolveProfile(t *testing.T) {
	tests := []struct {
		name         string
		flagProfile  string
		envProfile   string
		fmProfile    string
		want         string
		wantWarning  bool
	}{
		{
			name: "all empty",
			want: "",
		},
		{
			name:      "front matter only",
			fmProfile: "staging",
			want:      "staging",
		},
		{
			name:       "env var only",
			envProfile: "prod",
			want:       "prod",
		},
		{
			name:        "flag only",
			flagProfile: "dev",
			want:        "dev",
		},
		{
			name:        "flag overrides env var",
			flagProfile: "dev",
			envProfile:  "prod",
			want:        "dev",
		},
		{
			name:        "flag overrides front matter",
			flagProfile: "dev",
			fmProfile:   "staging",
			want:        "dev",
			wantWarning: true,
		},
		{
			name:        "env var overrides front matter",
			envProfile:  "prod",
			fmProfile:   "staging",
			want:        "prod",
			wantWarning: true,
		},
		{
			name:        "flag overrides both",
			flagProfile: "dev",
			envProfile:  "prod",
			fmProfile:   "staging",
			want:        "dev",
			wantWarning: true,
		},
		{
			name:       "same env var and front matter no warning",
			envProfile: "staging",
			fmProfile:  "staging",
			want:       "staging",
		},
		{
			name:        "same flag and front matter no warning",
			flagProfile: "staging",
			fmProfile:   "staging",
			want:        "staging",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TTRUN_PROFILE", tt.envProfile)

			got := resolveProfile(tt.flagProfile, tt.fmProfile)
			if got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestMergeProfileConfig(t *testing.T) {
	t.Run("override vault addr", func(t *testing.T) {
		base := config{DefaultVaultAddr: "https://base.vault", Cache: false}
		p := profile{Config: profileConfig{VaultAddr: "https://profile.vault"}}

		got := mergeProfileConfig(base, p)

		if got.DefaultVaultAddr != "https://profile.vault" {
			t.Errorf("VaultAddr = %q, want %q", got.DefaultVaultAddr, "https://profile.vault")
		}

		if got.Cache != false {
			t.Error("Cache should remain false")
		}
	})

	t.Run("override cache", func(t *testing.T) {
		base := config{DefaultVaultAddr: "https://base.vault", Cache: false}
		v := true
		p := profile{Config: profileConfig{Cache: &v}}

		got := mergeProfileConfig(base, p)

		if got.DefaultVaultAddr != "https://base.vault" {
			t.Errorf("VaultAddr = %q, want %q", got.DefaultVaultAddr, "https://base.vault")
		}

		if got.Cache != true {
			t.Error("Cache should be true")
		}
	})

	t.Run("no overrides", func(t *testing.T) {
		base := config{DefaultVaultAddr: "https://base.vault", Cache: true}
		p := profile{}

		got := mergeProfileConfig(base, p)

		if got.DefaultVaultAddr != "https://base.vault" {
			t.Errorf("VaultAddr = %q, want %q", got.DefaultVaultAddr, "https://base.vault")
		}

		if got.Cache != true {
			t.Error("Cache should remain true")
		}
	})

	t.Run("cache false override", func(t *testing.T) {
		base := config{Cache: true}
		v := false
		p := profile{Config: profileConfig{Cache: &v}}

		got := mergeProfileConfig(base, p)

		if got.Cache != false {
			t.Error("Cache should be false")
		}
	})
}

func TestResolveAPI(t *testing.T) {
	t.Run("override returned without expanding template", func(t *testing.T) {
		cfg := config{
			APIEndpointTemplate: "https://${api}.example.com",
			APIEndpoints:        map[string]string{"repository": "http://localhost:1080"},
		}

		r := newResolver(stubKeyFn(t), cfg, nil, false)

		got, err := r.resolve("api://repository")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}

		if got != "http://localhost:1080" {
			t.Errorf("got %q, want %q", got, "http://localhost:1080")
		}
	})

	t.Run("template substitutes ${api} and profile vars", func(t *testing.T) {
		cfg := config{
			APIEndpointTemplate: "https://${api}.api.${base_host}",
		}
		vars := map[string]string{"base_host": "stage.elephant.example"}

		r := newResolver(stubKeyFn(t), cfg, vars, false)

		got, err := r.resolve("api://repository")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}

		want := "https://repository.api.stage.elephant.example"
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("template uses default for missing var", func(t *testing.T) {
		cfg := config{
			APIEndpointTemplate: "https://${api}.api.${base_host:default.example}",
		}

		r := newResolver(stubKeyFn(t), cfg, nil, false)

		got, err := r.resolve("api://docbrowser")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}

		want := "https://docbrowser.api.default.example"
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})

	t.Run("falls back to default template when none configured", func(t *testing.T) {
		// The default template references vault, so resolution will fail
		// at vault lookup time. We only assert that the failure happens in
		// the vault layer (i.e. that we did expand the default template),
		// not in the api layer.
		r := newResolver(stubKeyFn(t), config{}, map[string]string{"vault_prefix": "stage"}, false)

		_, err := r.resolve("api://repository")
		if err == nil {
			t.Fatal("expected vault lookup error, got nil")
		}

		if strings.Contains(err.Error(), "no api-endpoint-template configured") {
			t.Errorf("default template should have been used; got %v", err)
		}
	})

	t.Run("empty name rejected", func(t *testing.T) {
		r := newResolver(stubKeyFn(t), config{APIEndpointTemplate: "x"}, nil, false)

		_, err := r.resolve("api://")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("unknown URL part rejected", func(t *testing.T) {
		r := newResolver(stubKeyFn(t), config{APIEndpointTemplate: "https://${api}.example.com"}, nil, false)

		_, err := r.resolve("api://repo/sub")
		if err == nil {
			t.Fatal("expected error, got nil")
		}

		if !strings.Contains(err.Error(), "unknown URL part") {
			t.Errorf("got %v, want unknown URL part error", err)
		}
	})

	t.Run("multiple slashes rejected", func(t *testing.T) {
		r := newResolver(stubKeyFn(t), config{APIEndpointTemplate: "x"}, nil, false)

		_, err := r.resolve("api://repo/host/extra")
		if err == nil {
			t.Fatal("expected error, got nil")
		}
	})

	t.Run("URL parts extracted from resolved template", func(t *testing.T) {
		cfg := config{
			APIEndpointTemplate: "https://user:pw@${api}.api.example.com:8443/v1/things?q=1#frag",
		}

		r := newResolver(stubKeyFn(t), cfg, nil, false)

		cases := map[string]string{
			"api://repository/scheme":   "https",
			"api://repository/host":     "repository.api.example.com:8443",
			"api://repository/hostname": "repository.api.example.com",
			"api://repository/port":     "8443",
			"api://repository/path":     "/v1/things",
			"api://repository/user":     "user",
			"api://repository/password": "pw",
			"api://repository/query":    "q=1",
			"api://repository/fragment": "frag",
		}

		for ref, want := range cases {
			got, err := r.resolve(ref)
			if err != nil {
				t.Errorf("resolve %q: %v", ref, err)
				continue
			}

			if got != want {
				t.Errorf("resolve %q: got %q, want %q", ref, got, want)
			}
		}
	})

	t.Run("URL parts extracted from per-API override", func(t *testing.T) {
		cfg := config{
			APIEndpointTemplate: "https://${api}.example.com",
			APIEndpoints:        map[string]string{"repository": "http://localhost:1080/prefix"},
		}

		r := newResolver(stubKeyFn(t), cfg, nil, false)

		got, err := r.resolve("api://repository/host")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}

		if got != "localhost:1080" {
			t.Errorf("got %q, want %q", got, "localhost:1080")
		}
	})

	t.Run("nested api ref hits recursion limit", func(t *testing.T) {
		// Template that refers back to itself via a different name; with no
		// override this will recurse until apiDepth >= 8.
		cfg := config{
			APIEndpointTemplate: "{{api://${api}-next}}",
		}

		r := newResolver(stubKeyFn(t), cfg, nil, false)

		_, err := r.resolve("api://a")
		if err == nil {
			t.Fatal("expected recursion error, got nil")
		}

		if !strings.Contains(err.Error(), "recursion limit") {
			t.Errorf("got %v, want a recursion-limit error", err)
		}
	})

	t.Run("nested api ref resolves through override at the bottom", func(t *testing.T) {
		// 'outer' template references {{api://inner}}; inner is overridden.
		cfg := config{
			APIEndpointTemplate: "wrap({{api://inner}})",
			APIEndpoints:        map[string]string{"inner": "https://inner.example"},
		}

		r := newResolver(stubKeyFn(t), cfg, nil, false)

		got, err := r.resolve("api://outer")
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}

		want := "wrap(https://inner.example)"
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	})
}

func TestRunProfileAPIEndpoint(t *testing.T) {
	t.Run("set then clear round-trips", func(t *testing.T) {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())

		err := runProfileAPIEndpoint([]string{"stage", "repository", "http://localhost:1080"}, false)
		if err != nil {
			t.Fatalf("set: %v", err)
		}

		profiles, err := loadProfiles()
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

		profiles, err = loadProfiles()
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

func TestResolveBarePath(t *testing.T) {
	r := newResolver(stubKeyFn(t), config{}, nil, false)

	t.Run("bare path errors with guidance", func(t *testing.T) {
		_, err := r.resolve("secret/path")
		if err == nil {
			t.Fatal("expected error, got nil")
		}

		want := `secret reference "secret/path" has no recognised scheme; use {{local://secret/path}}, {{vault://...}} or {{api://...}}`
		if err.Error() != want {
			t.Errorf("got %q, want %q", err.Error(), want)
		}
	})

	t.Run("vault prefix passes through", func(t *testing.T) {
		// This will fail for other reasons (no vault), but should not
		// trigger the unrecognised-scheme error.
		_, err := r.resolve("vault://mount/path.field")
		if err == nil {
			return
		}

		if strings.Contains(err.Error(), "no recognised scheme") {
			t.Errorf("vault:// ref should not trigger scheme error: %v", err)
		}
	})
}