package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Messages flowing from the session/controller goroutines to the client model.
type childStartedMsg struct{ pid int }

type childExitedMsg struct {
	code int
	err  error
}

type childOutputMsg struct {
	stream string // "stdout" or "stderr"
	text   string
}

type clientLogMsg struct {
	when  time.Time
	level string
	text  string
}

type connectedMsg struct {
	serverHost string
	hostFp     string
}

type fatalErrorMsg struct{ err error }

type hostKeyPromptMsg struct {
	title string
	body  string
	reply chan bool
}

type controllerDoneMsg struct{}

type clientAction int

const (
	actRestart clientAction = iota
	actQuit
)

type clientCtl struct {
	actions chan clientAction
}

func (c *clientCtl) request(a clientAction) {
	select {
	case c.actions <- a:
	default:
	}
}

type clientInfo struct {
	addr       string
	hostFp     string
	serverHost string
	cmdLine    string
}

type clientPhase int

const (
	phaseConnecting clientPhase = iota
	phaseRunning
	phaseError
)

type clientModel struct {
	info          clientInfo
	phase         clientPhase
	state         string
	stateLevel    string // "ok", "warn", "error", ""
	pid           int
	exitCode      *int
	output        strings.Builder
	viewport      viewport.Model
	log           []clientLogMsg
	ctl           *clientCtl
	spinner       spinner.Model
	pendingPrompt *hostKeyPromptMsg
	fatalErr      error
	width         int
	height        int
	quitting      bool
}

func newClientModel(info clientInfo, ctl *clientCtl) clientModel {
	vp := viewport.New(0, 0)

	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = subStyle

	return clientModel{
		info:     info,
		phase:    phaseConnecting,
		state:    "connecting",
		viewport: vp,
		spinner:  sp,
		ctl:      ctl,
	}
}

func (m clientModel) Init() tea.Cmd {
	return m.spinner.Tick
}

func (m clientModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.layoutViewport()

		return m, nil
	case tea.KeyMsg:
		return m.handleKey(msg)
	case spinner.TickMsg:
		var cmd tea.Cmd

		m.spinner, cmd = m.spinner.Update(msg)

		return m, cmd
	case hostKeyPromptMsg:
		p := msg
		m.pendingPrompt = &p

		return m, nil
	case connectedMsg:
		m.info.serverHost = msg.serverHost
		m.info.hostFp = msg.hostFp
		m.state = "starting"
		m.stateLevel = ""
		m.log = appendClientLog(m.log, clientLogMsg{
			when:  time.Now(),
			level: "ok",
			text:  "session opened with " + formatPeer(m.info.addr, msg.serverHost),
		})

		return m, nil
	case fatalErrorMsg:
		if m.quitting {
			return m, nil
		}

		m.phase = phaseError
		m.fatalErr = msg.err
		m.state = "error"
		m.stateLevel = "error"
		m.log = appendClientLog(m.log, clientLogMsg{
			when:  time.Now(),
			level: "error",
			text:  msg.err.Error(),
		})

		return m, nil
	case childStartedMsg:
		m.phase = phaseRunning
		m.pid = msg.pid
		m.exitCode = nil
		m.state = fmt.Sprintf("running (pid %d)", msg.pid)
		m.stateLevel = "ok"
		m.log = appendClientLog(m.log, clientLogMsg{when: time.Now(), level: "ok", text: m.state})

		return m, nil
	case childExitedMsg:
		m.pid = 0
		code := msg.code
		m.exitCode = &code

		switch {
		case msg.err != nil:
			m.state = fmt.Sprintf("exited with error: %v", msg.err)
			m.stateLevel = "error"
			m.log = appendClientLog(m.log, clientLogMsg{when: time.Now(), level: "error", text: m.state})
		case code == 0:
			m.state = "exited (code 0)"
			m.stateLevel = "ok"
			m.log = appendClientLog(m.log, clientLogMsg{when: time.Now(), level: "ok", text: m.state})
		default:
			m.state = fmt.Sprintf("exited (code %d)", code)
			m.stateLevel = "warn"
			m.log = appendClientLog(m.log, clientLogMsg{when: time.Now(), level: "warn", text: m.state})
		}

		return m, nil
	case childOutputMsg:
		m.output.WriteString(msg.text)
		m.output.WriteByte('\n')

		atBottom := m.viewport.AtBottom()
		m.viewport.SetContent(m.output.String())

		if atBottom {
			m.viewport.GotoBottom()
		}

		return m, nil
	case clientLogMsg:
		m.log = appendClientLog(m.log, msg)

		return m, nil
	case controllerDoneMsg:
		return m, tea.Quit
	}

	var cmd tea.Cmd

	m.viewport, cmd = m.viewport.Update(msg)

	return m, cmd
}

func (m clientModel) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.pendingPrompt != nil {
		switch msg.String() {
		case "y", "Y":
			m.pendingPrompt.reply <- true

			m.log = appendClientLog(m.log, clientLogMsg{
				when:  time.Now(),
				level: "ok",
				text:  "approved: " + m.pendingPrompt.title,
			})
			m.pendingPrompt = nil

			return m, nil
		case "n", "N":
			m.pendingPrompt.reply <- false

			m.log = appendClientLog(m.log, clientLogMsg{
				when:  time.Now(),
				level: "warn",
				text:  "denied: " + m.pendingPrompt.title,
			})
			m.pendingPrompt = nil

			return m, nil
		case "q", "ctrl+c":
			m.pendingPrompt.reply <- false

			m.pendingPrompt = nil
			m.quitting = true
			m.ctl.request(actQuit)

			return m, nil
		}

		return m, nil
	}

	switch msg.String() {
	case "q", "ctrl+c":
		if m.quitting {
			return m, nil
		}

		m.quitting = true
		m.state = "quitting…"
		m.stateLevel = "warn"
		m.log = appendClientLog(m.log, clientLogMsg{when: time.Now(), level: "warn", text: "quit requested"})
		m.ctl.request(actQuit)

		return m, nil
	case "r":
		if m.quitting || m.phase != phaseRunning {
			return m, nil
		}

		m.state = "restarting…"
		m.stateLevel = "warn"
		m.log = appendClientLog(m.log, clientLogMsg{when: time.Now(), level: "info", text: "restart requested"})
		m.ctl.request(actRestart)

		return m, nil
	case "ctrl+l":
		m.output.Reset()
		m.viewport.SetContent("")

		return m, nil
	}

	var cmd tea.Cmd

	m.viewport, cmd = m.viewport.Update(msg)

	return m, cmd
}

func (m *clientModel) layoutViewport() {
	headerHeight := 4
	footerHeight := 4

	h := max(m.height-headerHeight-footerHeight, 3)
	w := max(m.width, 20)

	m.viewport.Width = w
	m.viewport.Height = h
}

func appendClientLog(entries []clientLogMsg, e clientLogMsg) []clientLogMsg {
	entries = append(entries, e)
	if len(entries) > maxLogEntries {
		entries = entries[len(entries)-maxLogEntries:]
	}

	return entries
}

func (m clientModel) View() string {
	var b strings.Builder

	server := m.info.addr
	if m.info.serverHost != "" {
		server = m.info.serverHost + " (" + m.info.addr + ")"
	}

	b.WriteString(headerStyle.Render("ttrun client  " + server))
	b.WriteByte('\n')

	if m.info.hostFp != "" {
		b.WriteString(subStyle.Render("host fingerprint: " + m.info.hostFp))
		b.WriteByte('\n')
	}

	b.WriteString(subStyle.Render("command:          " + m.info.cmdLine))
	b.WriteByte('\n')

	stateStyle := subStyle

	switch m.stateLevel {
	case "ok":
		stateStyle = okStyle
	case "warn":
		stateStyle = warnStyle
	case "error":
		stateStyle = badStyle
	}

	switch {
	case m.pendingPrompt != nil:
		b.WriteString(stateStyle.Render("● " + m.state))
		b.WriteByte('\n')
		b.WriteString(m.renderPrompt(*m.pendingPrompt))
	case m.phase == phaseError:
		b.WriteString(stateStyle.Render("● " + m.state))
		b.WriteByte('\n')
		b.WriteString(m.renderError())
	case m.phase == phaseConnecting:
		b.WriteString(stateStyle.Render(m.spinner.View() + " " + m.state))
		b.WriteByte('\n')
		b.WriteString(viewportStyle.Render(m.viewport.View()))
	default:
		b.WriteString(stateStyle.Render("● " + m.state))
		b.WriteByte('\n')
		b.WriteString(viewportStyle.Render(m.viewport.View()))
	}

	b.WriteByte('\n')

	if len(m.log) > 0 {
		latest := m.log[len(m.log)-1]
		ts := latest.when.Format("15:04:05")
		fmt.Fprintf(&b, "%s  %s\n", subStyle.Render(ts), levelStyle(latest.level).Render(latest.text))
	}

	b.WriteString(helpStyle.Render(m.footer()))

	return b.String()
}

func (m clientModel) renderPrompt(p hostKeyPromptMsg) string {
	cardWidth := min(max(m.width-4, 30), 100)

	body := lipgloss.JoinVertical(lipgloss.Left,
		titleStyle.Render(p.title),
		"",
		p.body,
		"",
		keyStyle.Render("y")+" approve   "+keyStyle.Render("n")+" deny",
	)

	return cardStyle.Width(cardWidth).Render(body)
}

func (m clientModel) renderError() string {
	cardWidth := min(max(m.width-4, 30), 100)

	errStyle := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("196")).
		Padding(1, 2).
		Width(cardWidth)

	body := lipgloss.JoinVertical(lipgloss.Left,
		badStyle.Render("connection failed"),
		"",
		m.fatalErr.Error(),
	)

	return errStyle.Render(body)
}

func levelStyle(level string) lipgloss.Style {
	switch level {
	case "ok":
		return okStyle
	case "warn":
		return warnStyle
	case "error":
		return badStyle
	default:
		return subStyle
	}
}

func (m clientModel) footer() string {
	switch {
	case m.pendingPrompt != nil:
		return "y approve  •  n deny  •  q quit"
	case m.phase == phaseError:
		return "q quit"
	case m.phase == phaseConnecting:
		return "q quit"
	default:
		return "r restart  •  q quit  •  ctrl+l clear  •  ↑/↓ pgup/pgdn scroll"
	}
}

var viewportStyle = lipgloss.NewStyle().
	Border(lipgloss.NormalBorder()).
	BorderForeground(lipgloss.Color("241"))

// pumpLines reads from r line-by-line and forwards each line as a
// childOutputMsg to the program. It stops when r returns EOF or any error.
func pumpLines(r io.Reader, program *tea.Program, stream string) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		program.Send(childOutputMsg{stream: stream, text: scanner.Text()})
	}
}

// runClientController owns the child-process lifecycle. It reacts to actions
// from the TUI (restart, quit) and forwards lifecycle events back to the
// program. The catcher wraps the auxiliary goroutines (stdout/stderr pumps,
// the child wait) so that a panic in any of them tears the TUI down
// gracefully and surfaces the panic on a clean terminal.
func runClientController(
	program *tea.Program,
	ctl *clientCtl,
	catcher *panicCatcher,
	cmdArgs []string,
	resolve func() ([]string, error),
) {
	var (
		mu      sync.Mutex
		current *exec.Cmd
		doneSig chan struct{}
	)

	logf := func(level, format string, args ...any) {
		program.Send(clientLogMsg{
			when:  time.Now(),
			level: level,
			text:  fmt.Sprintf(format, args...),
		})
	}

	stopChild := func() {
		mu.Lock()
		c := current
		d := doneSig
		mu.Unlock()

		if c == nil {
			return
		}

		_ = c.Process.Signal(syscall.SIGINT)

		select {
		case <-d:
		case <-time.After(10 * time.Second):
			logf("warn", "child did not exit within 10s, sending SIGKILL")

			_ = c.Process.Kill()

			<-d
		}
	}

	startChild := func() {
		env, err := resolve()
		if err != nil {
			logf("error", "resolve: %v", err)

			return
		}

		logf("ok", "resolved %d env vars", len(env))

		cmd := exec.Command(cmdArgs[0], cmdArgs[1:]...) //nolint:gosec // running the given command is the point

		stdoutR, err := cmd.StdoutPipe()
		if err != nil {
			logf("error", "stdout pipe: %v", err)

			return
		}

		stderrR, err := cmd.StderrPipe()
		if err != nil {
			logf("error", "stderr pipe: %v", err)

			return
		}

		// IMPORTANT: do NOT use setupCmdEnv here. setupCmdEnv calls logCmd
		// which, in verbose mode, prints the resolved env (including secret
		// values) to os.Stderr. In --remote mode, the user could be running
		// ttrun with stderr redirected to a file, which would persist
		// secrets to disk and defeat the entire purpose of remote
		// resolution. Assign cmd.Env directly so secrets stay in process
		// memory only.
		cmd.Env = append(os.Environ(), env...)

		err = cmd.Start()
		if err != nil {
			logf("error", "start: %v", err)

			return
		}

		mu.Lock()
		current = cmd
		doneSig = make(chan struct{})
		ds := doneSig
		mu.Unlock()

		program.Send(childStartedMsg{pid: cmd.Process.Pid})

		catcher.goroutine(func() { pumpLines(stdoutR, program, "stdout") })
		catcher.goroutine(func() { pumpLines(stderrR, program, "stderr") })

		catcher.goroutine(func() {
			err := cmd.Wait()

			code := 0

			if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
				code = exitErr.ExitCode()
				err = nil
			}

			program.Send(childExitedMsg{code: code, err: err})

			mu.Lock()
			current = nil

			close(ds)

			doneSig = nil
			mu.Unlock()
		})
	}

	startChild()

	for a := range ctl.actions {
		switch a {
		case actRestart:
			stopChild()
			startChild()
		case actQuit:
			stopChild()

			return
		}
	}
}

// waitForQuit drains the actions channel until an actQuit is observed.
// Used by the session goroutine when it has nothing left to do but is
// waiting for the user to dismiss the TUI.
func waitForQuit(ctl *clientCtl) {
	for a := range ctl.actions {
		if a == actQuit {
			return
		}
	}
}
