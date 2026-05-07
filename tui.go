package main

import (
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

const maxLogEntries = 200

type promptMsg struct {
	id    int64
	title string
	body  string
	reply chan bool
}

type logMsg struct {
	when  time.Time
	level string
	text  string
}

type listenerErrorMsg struct{ err error }

// tuiPrompter is the bridge between connection-handling goroutines and the
// Bubble Tea program owning stdin/stdout. confirm blocks the caller until
// the operator has decided.
type tuiPrompter struct {
	program *tea.Program
	nextID  atomic.Int64
}

func (p *tuiPrompter) confirm(title, body string) (bool, error) {
	reply := make(chan bool, 1)
	id := p.nextID.Add(1)

	p.program.Send(promptMsg{id: id, title: title, body: body, reply: reply})

	return <-reply, nil
}

func (p *tuiPrompter) logf(level, format string, args ...any) {
	p.program.Send(logMsg{
		when:  time.Now(),
		level: level,
		text:  fmt.Sprintf(format, args...),
	})
}

type serverInfo struct {
	listen   string
	fp       string
	hostname string
}

type tuiModel struct {
	info     serverInfo
	queue    []promptMsg
	log      []logMsg
	spinner  spinner.Model
	width    int
	height   int
	quitting bool
}

var (
	titleStyle  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205"))
	subStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	headerStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
	keyStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("220"))
	helpStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("241"))
	okStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
	warnStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("214"))
	badStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
	cardStyle   = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("205")).
			Padding(1, 2)
)

func newTUIModel(info serverInfo) tuiModel {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = subStyle

	return tuiModel{info: info, spinner: sp}
}

func (m tuiModel) Init() tea.Cmd {
	return m.spinner.Tick
}

func (m tuiModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
	case tea.KeyMsg:
		switch msg.String() {
		case "ctrl+c", "q":
			for _, q := range m.queue {
				q.reply <- false
			}

			m.queue = nil
			m.quitting = true

			return m, tea.Quit
		case "y", "Y":
			if len(m.queue) > 0 {
				head := m.queue[0]
				head.reply <- true
				m.queue = m.queue[1:]
				m = m.appendLog("ok", "approved: "+head.title)
			}
		case "n", "N":
			if len(m.queue) > 0 {
				head := m.queue[0]
				head.reply <- false
				m.queue = m.queue[1:]
				m = m.appendLog("warn", "denied: "+head.title)
			}
		}
	case promptMsg:
		m.queue = append(m.queue, msg)
	case logMsg:
		m.log = appendLog(m.log, msg)
	case listenerErrorMsg:
		m = m.appendLog("error", "listener: "+msg.err.Error())

		return m, tea.Quit
	case spinner.TickMsg:
		var cmd tea.Cmd

		m.spinner, cmd = m.spinner.Update(msg)

		return m, cmd
	}

	return m, nil
}

func (m tuiModel) appendLog(level, text string) tuiModel {
	m.log = appendLog(m.log, logMsg{when: time.Now(), level: level, text: text})

	return m
}

func appendLog(entries []logMsg, e logMsg) []logMsg {
	entries = append(entries, e)
	if len(entries) > maxLogEntries {
		entries = entries[len(entries)-maxLogEntries:]
	}

	return entries
}

func (m tuiModel) View() string {
	if m.quitting {
		return ""
	}

	cardWidth := m.width - 4
	if cardWidth <= 0 || cardWidth > 100 {
		cardWidth = 100
	}

	var b strings.Builder

	heading := "ttrun server"
	if m.info.hostname != "" {
		heading = fmt.Sprintf("ttrun server  %s", m.info.hostname)
	}

	b.WriteString(headerStyle.Render(heading))
	b.WriteByte('\n')
	b.WriteString(subStyle.Render("listening on:     " + m.info.listen))
	b.WriteByte('\n')
	b.WriteString(subStyle.Render("host fingerprint: " + m.info.fp))
	b.WriteString("\n\n")

	if len(m.queue) > 0 {
		head := m.queue[0]

		more := ""
		if n := len(m.queue) - 1; n > 0 {
			more = subStyle.Render(fmt.Sprintf("  (+%d queued)", n))
		}

		body := lipgloss.JoinVertical(lipgloss.Left,
			titleStyle.Render(head.title)+more,
			"",
			head.body,
			"",
			keyStyle.Render("y")+" approve   "+keyStyle.Render("n")+" deny",
		)

		b.WriteString(cardStyle.Width(cardWidth).Render(body))
	} else {
		b.WriteString("  " + m.spinner.View() + " waiting for connections")
	}

	b.WriteString("\n\n")
	b.WriteString(subStyle.Render("Activity"))
	b.WriteByte('\n')

	if len(m.log) == 0 {
		b.WriteString(helpStyle.Render("  (no events yet)"))
		b.WriteByte('\n')
	} else {
		show := min(len(m.log), 12)

		for _, e := range m.log[len(m.log)-show:] {
			var ls lipgloss.Style

			switch e.level {
			case "ok":
				ls = okStyle
			case "warn":
				ls = warnStyle
			case "error":
				ls = badStyle
			default:
				ls = subStyle
			}

			ts := e.when.Format("15:04:05")
			fmt.Fprintf(&b, "  %s  %s\n", subStyle.Render(ts), ls.Render(e.text))
		}
	}

	b.WriteString("\n" + helpStyle.Render("y/n approve or deny  •  q to quit"))

	return b.String()
}
