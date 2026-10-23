// Package resolve is ttrun's resolution pipeline: it parses an env file,
// selects the active profile, substitutes profile variables and resolves
// every {{local://...}}, {{vault://...}} and {{api://...}} reference.
//
// ttrun's own commands run on it, and so can another program that needs to
// resolve an env file the way ttrun would, such as one that resolves on
// behalf of a remote client. A resolution never prompts unless the caller
// asks it to with [WithPrompt], so a caller that owns the terminal, or has
// none, is not blocked on stdin.
package resolve

import (
	"context"
	"fmt"
	"io"

	"github.com/ttab/ttrun/internal/store"
)

// Entry is one resolved variable.
type Entry struct {
	// Name is the variable name.
	Name string
	// Value is the resolved value.
	Value string
	// Refs are the references the value resolves from, such as
	// vault://mount/path.field, in the order they appear in the env file
	// and each once. A literal value has none.
	Refs []string
}

// Environ renders entries as NAME=value strings for a process environment.
func Environ(entries []Entry) []string {
	env := make([]string, 0, len(entries))

	for _, e := range entries {
		env = append(env, e.Name+"="+e.Value)
	}

	return env
}

// Option configures a resolution.
type Option func(*options)

type options struct {
	prompt   PromptFunc
	trace    io.Writer
	warnings io.Writer
}

// WithPrompt asks fn for a local:// secret that is missing from the store,
// and saves the answer. Without it a missing secret fails the resolution.
func WithPrompt(fn PromptFunc) Option {
	return func(o *options) { o.prompt = fn }
}

// WithTrace writes each vault command to w before running it, and sends the
// command's stderr there. Without it nothing is traced.
func WithTrace(w io.Writer) Option {
	return func(o *options) { o.trace = w }
}

// WithWarnings writes warnings to w, such as a profile given by the caller
// or by TTRUN_PROFILE overriding the env file's own. Without it warnings are
// dropped.
func WithWarnings(w io.Writer) Option {
	return func(o *options) { o.warnings = w }
}

// Env is an env file loaded under its effective profile and ready to be
// resolved.
type Env struct {
	// Profile is the profile that was selected, empty for none.
	Profile string
	// Entries are the env file's lines with profile variables substituted,
	// in file order.
	Entries []EnvEntry

	r *resolver
}

// Load parses an env file and prepares it for resolution. The profile is
// chosen from, in order of precedence, the profile argument, the
// TTRUN_PROFILE environment variable and the env file's front matter; an
// empty profile argument defers to the other two.
func Load(envFile []byte, profile string, opts ...Option) (*Env, error) {
	var o options

	for _, opt := range opts {
		opt(&o)
	}

	ef, err := parseEnvFileBytes(envFile)
	if err != nil {
		return nil, err
	}

	name, warning := resolveProfile(profile, ef.profile)
	if warning != "" && o.warnings != nil {
		_, _ = fmt.Fprintf(o.warnings, "ttrun: warning: %s\n", warning)
	}

	cfg, vars, err := loadEffectiveConfig(name)
	if err != nil {
		return nil, err
	}

	entries, err := substituteEntryVars(ef.entries, vars)
	if err != nil {
		return nil, err
	}

	return &Env{
		Profile: name,
		Entries: entries,
		r:       newResolver(store.KeyProvider(), cfg, vars, o),
	}, nil
}

// Resolve resolves every entry, failing on the first one that does not
// resolve.
func (e *Env) Resolve(ctx context.Context) ([]Entry, error) {
	resolved := make([]Entry, 0, len(e.Entries))

	for _, entry := range e.Entries {
		r, err := e.ResolveEntry(ctx, entry)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", entry.Key, err)
		}

		resolved = append(resolved, r)
	}

	return resolved, nil
}

// ResolveEntry resolves a single entry.
func (e *Env) ResolveEntry(ctx context.Context, entry EnvEntry) (Entry, error) {
	value, err := e.r.interpolate(ctx, entry.Value)
	if err != nil {
		return Entry{}, err
	}

	return Entry{
		Name:  entry.Key,
		Value: value,
		Refs:  References(entry.Value),
	}, nil
}

// Pull fetches every vault path the entries refer to and stores all of
// their fields in the vault cache, whether or not caching is enabled. It
// reports the number of fields and paths cached; an env file without vault
// references caches nothing and is not an error.
func (e *Env) Pull(ctx context.Context) (fields, paths int, err error) {
	refs := collectVaultRefs(e.Entries)
	if len(refs) == 0 {
		return 0, 0, nil
	}

	addr, err := e.r.vaultAddr()
	if err != nil {
		return 0, 0, err
	}

	// Group refs by mount/path to avoid duplicate vault calls
	type pathKey struct {
		mount string
		path  string
	}

	groups := make(map[pathKey]struct{})

	for _, ref := range refs {
		v, err := parseVaultRef(ref)
		if err != nil {
			return 0, 0, err
		}

		groups[pathKey{mount: v.mount, path: v.path}] = struct{}{}
	}

	for pk := range groups {
		got, err := e.r.vaultGet(ctx, pk.mount, pk.path, addr)
		if err != nil {
			return 0, 0, err
		}

		err = e.r.cacheFields(addr, pk.mount, pk.path, got)
		if err != nil {
			return 0, 0, err
		}

		fields += len(got)
	}

	return fields, len(groups), nil
}

// Resolve loads an env file and resolves every entry: [Load] followed by
// [Env.Resolve].
func Resolve(ctx context.Context, envFile []byte, profile string, opts ...Option) ([]Entry, error) {
	env, err := Load(envFile, profile, opts...)
	if err != nil {
		return nil, err
	}

	return env.Resolve(ctx)
}
