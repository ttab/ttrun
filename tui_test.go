package main

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// pushKey applies a single keypress to the model and returns the updated
// model. The cmd is discarded since we don't need to run it for these
// state-only tests.
func pushKey(m tuiModel, runes ...rune) tuiModel {
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: runes})

	return updated.(tuiModel)
}

func TestTUIApprove(t *testing.T) {
	m := newTUIModel(serverInfo{listen: ":22022", fp: "SHA256:test"})

	reply := make(chan bool, 1)
	updated, _ := m.Update(promptMsg{id: 1, title: "x", body: "y", reply: reply})
	m = updated.(tuiModel)

	if len(m.queue) != 1 {
		t.Fatalf("queue len = %d, want 1", len(m.queue))
	}

	m = pushKey(m, 'y')

	select {
	case got := <-reply:
		if !got {
			t.Errorf("reply = false, want true")
		}
	default:
		t.Fatal("expected reply on channel after pressing y")
	}

	if len(m.queue) != 0 {
		t.Errorf("queue len = %d after approve, want 0", len(m.queue))
	}

	if len(m.log) != 1 || m.log[0].level != "ok" {
		t.Errorf("expected one ok log entry, got %+v", m.log)
	}
}

func TestTUIDeny(t *testing.T) {
	m := newTUIModel(serverInfo{listen: ":22022", fp: "SHA256:test"})

	reply := make(chan bool, 1)
	updated, _ := m.Update(promptMsg{id: 1, title: "x", body: "y", reply: reply})
	m = updated.(tuiModel)

	m = pushKey(m, 'n')

	select {
	case got := <-reply:
		if got {
			t.Errorf("reply = true, want false")
		}
	default:
		t.Fatal("expected reply on channel after pressing n")
	}

	if len(m.queue) != 0 {
		t.Errorf("queue len = %d after deny, want 0", len(m.queue))
	}
}

func TestTUIQueueProcessesHeadFirst(t *testing.T) {
	m := newTUIModel(serverInfo{listen: ":22022", fp: "SHA256:test"})

	r1 := make(chan bool, 1)
	r2 := make(chan bool, 1)

	for _, msg := range []promptMsg{
		{id: 1, title: "first", body: "", reply: r1},
		{id: 2, title: "second", body: "", reply: r2},
	} {
		updated, _ := m.Update(msg)
		m = updated.(tuiModel)
	}

	if len(m.queue) != 2 {
		t.Fatalf("queue len = %d, want 2", len(m.queue))
	}

	m = pushKey(m, 'y')

	select {
	case got := <-r1:
		if !got {
			t.Errorf("r1 = false, want true")
		}
	default:
		t.Fatal("expected r1 to receive a reply first")
	}

	select {
	case <-r2:
		t.Fatal("r2 should not have received a reply yet")
	default:
	}

	if len(m.queue) != 1 || m.queue[0].id != 2 {
		t.Errorf("expected queue head id 2, got %+v", m.queue)
	}
}

func TestTUIQuitFailsAllPending(t *testing.T) {
	m := newTUIModel(serverInfo{listen: ":22022", fp: "SHA256:test"})

	r1 := make(chan bool, 1)
	r2 := make(chan bool, 1)

	for _, msg := range []promptMsg{
		{id: 1, title: "first", body: "", reply: r1},
		{id: 2, title: "second", body: "", reply: r2},
	} {
		updated, _ := m.Update(msg)
		m = updated.(tuiModel)
	}

	updated, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	m = updated.(tuiModel)

	if cmd == nil {
		t.Fatal("expected tea.Quit cmd from q press")
	}

	for _, r := range []chan bool{r1, r2} {
		select {
		case got := <-r:
			if got {
				t.Errorf("pending prompt got reply true, want false")
			}
		default:
			t.Fatal("pending prompt did not receive a reply on quit")
		}
	}
}

func TestClientHostKeyPromptApprove(t *testing.T) {
	ctl := &clientCtl{actions: make(chan clientAction, 4)}
	m := newClientModel(clientInfo{addr: "host:22022"}, ctl)

	reply := make(chan bool, 1)
	updated, _ := m.Update(hostKeyPromptMsg{title: "host key", body: "fp", reply: reply})
	m = updated.(clientModel)

	if m.pendingPrompt == nil {
		t.Fatal("expected pendingPrompt to be set")
	}

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'y'}})
	m = updated.(clientModel)

	select {
	case got := <-reply:
		if !got {
			t.Errorf("reply = false, want true")
		}
	default:
		t.Fatal("expected reply on y press")
	}

	if m.pendingPrompt != nil {
		t.Errorf("pendingPrompt should be cleared after reply")
	}
}

func TestClientHostKeyPromptDenyOnQuit(t *testing.T) {
	ctl := &clientCtl{actions: make(chan clientAction, 4)}
	m := newClientModel(clientInfo{addr: "host:22022"}, ctl)

	reply := make(chan bool, 1)
	updated, _ := m.Update(hostKeyPromptMsg{title: "x", body: "y", reply: reply})
	m = updated.(clientModel)

	updated, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'q'}})
	m = updated.(clientModel)

	select {
	case got := <-reply:
		if got {
			t.Errorf("reply = true, want false")
		}
	default:
		t.Fatal("expected reply on q press")
	}

	if !m.quitting {
		t.Errorf("expected quitting flag set")
	}

	select {
	case a := <-ctl.actions:
		if a != actQuit {
			t.Errorf("expected actQuit, got %v", a)
		}
	default:
		t.Fatal("expected actQuit on actions channel")
	}
}

func TestTUILogTrimsToMax(t *testing.T) {
	m := newTUIModel(serverInfo{listen: ":22022", fp: "SHA256:test"})

	for range maxLogEntries + 50 {
		updated, _ := m.Update(logMsg{level: "info", text: "x"})
		m = updated.(tuiModel)
	}

	if len(m.log) != maxLogEntries {
		t.Errorf("log len = %d, want %d", len(m.log), maxLogEntries)
	}
}
