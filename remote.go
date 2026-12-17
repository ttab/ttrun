package main

// Invariant for this file and client_tui.go: a ttrun client running with
// --remote must never persist resolved secrets — or any data derived from
// them — to disk. Resolution lives entirely in the SSH session; the
// resolved env returned by the server stays in process memory until the
// child process inherits it. The encrypted secrets store, vault cache, and
// OS keychain code paths are deliberately unreachable from this file.
//
// This is enforced by TestClientRemoteHasNoLocalStoreReferences, which
// fails the build if remote.go or client_tui.go references any local-store
// symbol.
//
// The only on-disk state the client touches is non-secret peer state:
//   - $XDG_CONFIG_HOME/ttrun/client_ed25519 (the client's SSH identity)
//   - $XDG_CONFIG_HOME/ttrun/known_hosts    (trusted server host keys)
//   - $XDG_CONFIG_HOME/ttrun/config.json    (default remote address etc.)
//   - the user's env file (e.g. ttrun.env)  (input, sent to the server verbatim)

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/crypto/ssh"
)

const remoteDefaultPort = "22022"

// runRemote is the entry point for client mode. In --debug mode it dials
// synchronously and prints the resolved env. Otherwise it spins up the
// Bubble Tea TUI and runs the SSH session inside a goroutine, routing the
// host-key TOFU prompt through the same program so the user never sees
// raw stdin/stdout.
func runRemote(addr, envFile string, cmdArgs []string, profileFlag string, debug bool) error {
	addr = ensureRemotePort(addr)

	signer, err := loadOrCreateEd25519(clientKeyPath(), "ttrun-client")
	if err != nil {
		return err
	}

	if debug {
		return runRemoteDebug(addr, signer, envFile, profileFlag)
	}

	if len(cmdArgs) == 0 {
		return errors.New("no command specified after '--'")
	}

	info := clientInfo{
		addr:    addr,
		cmdLine: strings.Join(cmdArgs, " "),
	}

	ctl := &clientCtl{actions: make(chan clientAction, 8)}
	model := newClientModel(info, ctl)

	program := tea.NewProgram(model, tea.WithAltScreen(), tea.WithMouseCellMotion())
	catcher := newPanicCatcher(program)

	catcher.goroutine(func() {
		runClientSession(program, ctl, catcher, addr, signer, envFile, cmdArgs, profileFlag)
	})

	_, err = program.Run()

	close(ctl.actions)

	if panicErr := catcher.captured(); panicErr != nil {
		return panicErr
	}

	if err != nil {
		return fmt.Errorf("run tui: %w", err)
	}

	return nil
}

// runRemoteDebug is the non-TUI path used by --debug. It still uses the
// same SSH protocol but prompts for unknown host keys on stderr/stdin.
func runRemoteDebug(addr string, signer ssh.Signer, envFile, profileFlag string) error {
	cli, err := dialRemoteCLI(addr, signer)
	if err != nil {
		return err
	}

	defer func() { _ = cli.Close() }()

	sess, err := cli.NewSession()
	if err != nil {
		return fmt.Errorf("open ssh session: %w", err)
	}

	defer func() { _ = sess.Close() }()

	resolve, err := newSessionResolver(sess, envFile, profileFlag)
	if err != nil {
		return err
	}

	env, err := resolve()
	if err != nil {
		return err
	}

	for _, kv := range env {
		fmt.Println(kv)
	}

	return nil
}

func runClientSession(
	program *tea.Program,
	ctl *clientCtl,
	catcher *panicCatcher,
	addr string,
	signer ssh.Signer,
	envFile string,
	cmdArgs []string,
	profileFlag string,
) {
	defer program.Send(controllerDoneMsg{})

	cli, err := dialRemoteWithTUI(addr, signer, program)
	if err != nil {
		program.Send(fatalErrorMsg{err: err})
		waitForQuit(ctl)

		return
	}

	defer func() { _ = cli.Close() }()

	sess, err := cli.NewSession()
	if err != nil {
		program.Send(fatalErrorMsg{err: fmt.Errorf("open ssh session: %w", err)})
		waitForQuit(ctl)

		return
	}

	defer func() { _ = sess.Close() }()

	resolve, err := newSessionResolver(sess, envFile, profileFlag)
	if err != nil {
		program.Send(fatalErrorMsg{err: err})
		waitForQuit(ctl)

		return
	}

	program.Send(connectedMsg{
		serverHost: hostnameFromSSHVersion(cli.ServerVersion()),
		hostFp:     remoteHostFingerprint(addr),
	})

	runClientController(program, ctl, catcher, cmdArgs, resolve)
}

// newSessionResolver wires up the SSH session for line-delimited JSON
// resolve requests and returns a function that performs one resolve.
func newSessionResolver(sess *ssh.Session, envFile, profileFlag string) (func() ([]string, error), error) {
	stdin, err := sess.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("session stdin: %w", err)
	}

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("session stdout: %w", err)
	}

	err = sess.Shell()
	if err != nil {
		return nil, fmt.Errorf("start session: %w", err)
	}

	enc := json.NewEncoder(stdin)
	dec := json.NewDecoder(stdout)

	resolve := func() ([]string, error) {
		data, err := os.ReadFile(envFile)
		if err != nil {
			return nil, fmt.Errorf("open env file: %w", err)
		}

		err = enc.Encode(remoteRequest{
			Action:  actionResolve,
			EnvFile: data,
			Profile: profileFlag,
		})
		if err != nil {
			return nil, fmt.Errorf("send request: %w", err)
		}

		var resp remoteResponse

		err = dec.Decode(&resp)
		if err != nil {
			return nil, fmt.Errorf("read response: %w", err)
		}

		if resp.Error != "" {
			return nil, errors.New(resp.Error)
		}

		return resp.Env, nil
	}

	return resolve, nil
}

// remoteHostFingerprint returns the SHA256 fingerprint recorded in
// known_hosts for the given address, or an empty string if no entry
// matches.
func remoteHostFingerprint(addr string) string {
	data, err := os.ReadFile(knownHostsPath())
	if err != nil {
		return ""
	}

	want := normalizeHostPort(addr)

	rest := data
	for len(rest) > 0 {
		_, hosts, key, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}

		rest = next

		if slices.Contains(hosts, want) {
			return keyFingerprint(key)
		}
	}

	return ""
}

func ensureRemotePort(addr string) string {
	if strings.Contains(addr, ":") {
		_, _, err := net.SplitHostPort(addr)
		if err == nil {
			return addr
		}
	}

	return net.JoinHostPort(addr, remoteDefaultPort)
}

func dialRemoteWithTUI(addr string, signer ssh.Signer, program *tea.Program) (*ssh.Client, error) {
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		res, err := lookupKnownHost(knownHostsPath(), addr, key)
		if err != nil {
			return err
		}

		switch res.status {
		case knownHostMatch:
			return nil
		case knownHostMismatch:
			return fmt.Errorf("host key mismatch for %s\n  offered:  %s\n  expected: %s\nIf the server changed keys, edit %s",
				addr, keyFingerprint(key), keyFingerprint(res.existing), knownHostsPath())
		case knownHostUnknown:
			// The user decides, below.
		}

		reply := make(chan bool, 1)
		program.Send(hostKeyPromptMsg{
			title: fmt.Sprintf("unknown host key for %s", addr),
			body: fmt.Sprintf(
				"type:        %s\nfingerprint: %s\n\nApproving will append this host to known_hosts.",
				key.Type(), keyFingerprint(key),
			),
			reply: reply,
		})

		if !<-reply {
			return errors.New("host key rejected")
		}

		return appendKnownHost(knownHostsPath(), addr, key)
	}

	return doDial(addr, signer, cb)
}

func dialRemoteCLI(addr string, signer ssh.Signer) (*ssh.Client, error) {
	cb := func(_ string, _ net.Addr, key ssh.PublicKey) error {
		res, err := lookupKnownHost(knownHostsPath(), addr, key)
		if err != nil {
			return err
		}

		switch res.status {
		case knownHostMatch:
			return nil
		case knownHostMismatch:
			return fmt.Errorf("host key mismatch for %s\n  offered:  %s\n  expected: %s\nIf the server changed keys, edit %s",
				addr, keyFingerprint(key), keyFingerprint(res.existing), knownHostsPath())
		case knownHostUnknown:
			// The user decides, below.
		}

		fmt.Fprintf(os.Stderr, "\nttrun: unknown host key for %s\n  type:        %s\n  fingerprint: %s\n",
			addr, key.Type(), keyFingerprint(key))
		fmt.Fprint(os.Stderr, "Trust this host and add to known_hosts? [y/N] ")

		answer, err := readLine()
		if err != nil {
			return fmt.Errorf("read response: %w", err)
		}

		ok := strings.ToLower(strings.TrimSpace(answer))
		if ok != "y" && ok != "yes" {
			return errors.New("host key rejected")
		}

		return appendKnownHost(knownHostsPath(), addr, key)
	}

	return doDial(addr, signer, cb)
}

func doDial(addr string, signer ssh.Signer, hostKey ssh.HostKeyCallback) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User:            "ttrun",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKey,
		ClientVersion:   sshVersionString("client"),
		Timeout:         10 * time.Second,
	}

	cli, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", addr, err)
	}

	return cli, nil
}
