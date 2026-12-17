package main

import (
	"errors"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

// minimalModel is a no-op tea.Model used just so we can construct a real
// tea.Program for the panic catcher tests. We never call program.Run() in
// these tests; we only need a program instance that .Kill() can act on.
type minimalModel struct{}

func (minimalModel) Init() tea.Cmd                         { return nil }
func (minimalModel) Update(_ tea.Msg) (tea.Model, tea.Cmd) { return minimalModel{}, nil }
func (minimalModel) View() string                          { return "" }

func TestPanicCatcherCapturesPanic(t *testing.T) {
	prog := tea.NewProgram(minimalModel{})
	pc := newPanicCatcher(prog)

	done := make(chan struct{})

	pc.goroutine(func() {
		defer close(done)

		panic("boom")
	})

	<-done

	got := pc.captured()
	if got == nil {
		t.Fatal("expected captured panic, got nil")
	}

	msg := got.Error()

	if !strings.Contains(msg, "boom") {
		t.Errorf("captured error %q missing panic value", msg)
	}

	if !strings.Contains(msg, "TestPanicCatcherCapturesPanic") {
		t.Errorf("captured error %q missing stack trace", msg)
	}

	if _, ok := errors.AsType[*fatalPanic](got); !ok {
		t.Errorf("captured error %T is not *fatalPanic", got)
	}
}

func TestPanicCatcherClean(t *testing.T) {
	prog := tea.NewProgram(minimalModel{})
	pc := newPanicCatcher(prog)

	done := make(chan struct{})

	pc.goroutine(func() {
		defer close(done)
		// no panic
	})

	<-done

	if got := pc.captured(); got != nil {
		t.Errorf("captured should be nil for clean goroutine, got %v", got)
	}
}

func TestPanicCatcherStoresFirstPanicOnly(t *testing.T) {
	prog := tea.NewProgram(minimalModel{})
	pc := newPanicCatcher(prog)

	done1 := make(chan struct{})
	done2 := make(chan struct{})

	pc.goroutine(func() {
		defer close(done1)

		panic("first")
	})

	<-done1

	pc.goroutine(func() {
		defer close(done2)

		panic("second")
	})

	<-done2

	got := pc.captured()
	if got == nil {
		t.Fatal("expected captured panic")
	}

	if !strings.Contains(got.Error(), "first") {
		t.Errorf("expected first panic to be retained, got %q", got.Error())
	}
}
