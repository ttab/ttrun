package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"

	tea "github.com/charmbracelet/bubbletea"
	"golang.org/x/crypto/ssh"
)

func runServe(listen string, verbose bool) error {
	hostSigner, err := loadOrCreateEd25519(hostKeyPath(), "ttrun-host")
	if err != nil {
		return err
	}

	listener, err := net.Listen("tcp", listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", listen, err)
	}

	defer func() { _ = listener.Close() }()

	info := serverInfo{
		listen:   listen,
		fp:       keyFingerprint(hostSigner.PublicKey()),
		hostname: localHostname(),
	}

	program := tea.NewProgram(newTUIModel(info), tea.WithAltScreen())
	prompter := &tuiPrompter{program: program}
	catcher := newPanicCatcher(program)

	sshCfg := &ssh.ServerConfig{
		ServerVersion: sshVersionString("server"),
		PublicKeyCallback: func(meta ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
			return authenticateClient(prompter, meta, offered)
		},
	}

	sshCfg.AddHostKey(hostSigner)

	catcher.goroutine(func() {
		acceptLoop(listener, sshCfg, prompter, catcher, verbose)
	})

	_, err = program.Run()

	if panicErr := catcher.captured(); panicErr != nil {
		return panicErr
	}

	if err != nil {
		return fmt.Errorf("run tui: %w", err)
	}

	return nil
}

func authenticateClient(prompter *tuiPrompter, meta ssh.ConnMetadata, offered ssh.PublicKey) (*ssh.Permissions, error) {
	ok, err := authorizedKeyAllowed(authorizedKeysPath(), offered)
	if err != nil {
		return nil, err
	}

	clientHost := hostnameFromSSHVersion(meta.ClientVersion())

	perms := &ssh.Permissions{
		Extensions: map[string]string{
			"pubkey-fp":   keyFingerprint(offered),
			"client-host": clientHost,
		},
	}

	if ok {
		return perms, nil
	}

	from := formatPeer(meta.RemoteAddr().String(), clientHost)

	title := fmt.Sprintf("unknown client key from %s", from)
	body := fmt.Sprintf(
		"type:        %s\nfingerprint: %s\n\nApproving will append this key to authorized_keys.",
		offered.Type(), keyFingerprint(offered),
	)

	approved, err := prompter.confirm(title, body)
	if err != nil {
		return nil, err
	}

	if !approved {
		return nil, errors.New("client key rejected")
	}

	comment := "ttrun-client@" + meta.RemoteAddr().String()
	if clientHost != "" {
		comment = "ttrun-client@" + clientHost + " (" + meta.RemoteAddr().String() + ")"
	}

	err = appendAuthorizedKey(authorizedKeysPath(), offered, comment)
	if err != nil {
		return nil, err
	}

	return perms, nil
}

// formatPeer renders an address with an optional nice hostname.
func formatPeer(addr, hostname string) string {
	if hostname == "" {
		return addr
	}

	return hostname + " (" + addr + ")"
}

func acceptLoop(listener net.Listener, sshCfg *ssh.ServerConfig, prompter *tuiPrompter, catcher *panicCatcher, verbose bool) {
	for {
		nConn, err := listener.Accept()
		if err != nil {
			prompter.program.Send(listenerErrorMsg{err: err})

			return
		}

		conn := nConn

		catcher.goroutine(func() {
			handleServerConn(conn, sshCfg, prompter, catcher, verbose)
		})
	}
}

func handleServerConn(nConn net.Conn, cfg *ssh.ServerConfig, prompter *tuiPrompter, catcher *panicCatcher, verbose bool) {
	conn, chans, reqs, err := ssh.NewServerConn(nConn, cfg)
	if err != nil {
		prompter.logf("warn", "handshake from %s: %v", nConn.RemoteAddr(), err)
		_ = nConn.Close()

		return
	}

	defer func() { _ = conn.Close() }()

	catcher.goroutine(func() { ssh.DiscardRequests(reqs) })

	fp := ""
	clientHost := ""

	if conn.Permissions != nil {
		fp = conn.Permissions.Extensions["pubkey-fp"]
		clientHost = conn.Permissions.Extensions["client-host"]
	}

	peer := formatPeer(conn.RemoteAddr().String(), clientHost)

	title := fmt.Sprintf("session from %s", peer)
	body := fmt.Sprintf(
		"fingerprint: %s\n\nApproving lets the client request env-file resolutions over this connection.",
		fp,
	)

	approved, err := prompter.confirm(title, body)
	if err != nil {
		prompter.logf("error", "prompt: %v", err)

		return
	}

	if !approved {
		prompter.logf("warn", "session rejected from %s", peer)

		return
	}

	prompter.logf("ok", "session opened from %s", peer)

	for newChan := range chans {
		if newChan.ChannelType() != "session" {
			_ = newChan.Reject(ssh.UnknownChannelType, "only sessions are supported")

			continue
		}

		ch, chReqs, err := newChan.Accept()
		if err != nil {
			prompter.logf("warn", "accept channel: %v", err)

			continue
		}

		channel := ch
		channelReqs := chReqs

		catcher.goroutine(func() {
			handleSessionRequests(channelReqs)
		})

		catcher.goroutine(func() {
			handleSessionChannel(channel, prompter, verbose)
		})
	}

	prompter.logf("info", "session closed from %s", peer)
}

func handleSessionRequests(reqs <-chan *ssh.Request) {
	for r := range reqs {
		switch r.Type {
		case "shell", "exec", "subsystem":
			if r.WantReply {
				_ = r.Reply(true, nil)
			}
		default:
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}
}

func handleSessionChannel(ch ssh.Channel, prompter *tuiPrompter, verbose bool) {
	defer func() { _ = ch.Close() }()

	dec := json.NewDecoder(ch)
	enc := json.NewEncoder(ch)

	for {
		var req remoteRequest

		err := dec.Decode(&req)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}

			prompter.logf("warn", "decode request: %v", err)

			return
		}

		resp := serveRequest(req, verbose)

		if resp.Error != "" {
			prompter.logf("warn", "resolve: %s", resp.Error)
		} else {
			prompter.logf("info", "resolved %d env vars", len(resp.Env))
		}

		err = enc.Encode(resp)
		if err != nil {
			prompter.logf("warn", "encode response: %v", err)

			return
		}
	}
}

func serveRequest(req remoteRequest, verbose bool) remoteResponse {
	switch req.Action {
	case actionResolve:
		env, err := resolveForRemote(req.EnvFile, req.Profile, verbose)
		if err != nil {
			return remoteResponse{Error: err.Error()}
		}

		return remoteResponse{Env: env}
	default:
		return remoteResponse{Error: fmt.Sprintf("unknown action %q", req.Action)}
	}
}

// resolveForRemote runs the local resolution pipeline non-interactively.
// The local secrets store and any vault credentials must be set up by the
// operator in advance: missing secrets are reported as errors instead of
// prompting.
func resolveForRemote(envFileBytes []byte, profileFlag string, verbose bool) ([]string, error) {
	ef, err := parseEnvFileBytes(envFileBytes)
	if err != nil {
		return nil, err
	}

	cfg, vars, err := loadEffectiveConfig(resolveProfile(profileFlag, ef.profile))
	if err != nil {
		return nil, err
	}

	entries, err := substituteEntryVars(ef.entries, vars)
	if err != nil {
		return nil, err
	}

	resolver := newResolver(keyProvider(), cfg, vars, verbose)
	resolver.nonInteractive = true

	return resolveSecrets(entries, resolver)
}
