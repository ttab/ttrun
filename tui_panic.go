package main

import (
	"fmt"
	"runtime/debug"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"
)

// panicCatcher wires goroutines spawned alongside a Bubble Tea program with
// a deferred recover. When any wrapped goroutine panics, the program is
// killed (which restores the terminal via tea.Program.shutdown) and the
// first captured panic is stored. The top-level caller surfaces it as an
// error after program.Run() returns, so the panic stack is printed on a
// clean terminal instead of corrupting the TUI's screen.
type panicCatcher struct {
	program *tea.Program
	fatal   atomic.Pointer[fatalPanic]
}

type fatalPanic struct {
	value any
	stack []byte
}

func (fp *fatalPanic) Error() string {
	return fmt.Sprintf("panic: %v\n\n%s", fp.value, fp.stack)
}

func newPanicCatcher(program *tea.Program) *panicCatcher {
	return &panicCatcher{program: program}
}

// recover is meant to be called from a deferred function on every goroutine
// that interacts with the TUI. On panic it captures the panic value plus a
// fresh stack trace and tells the program to terminate.
func (pc *panicCatcher) recover() {
	r := recover()
	if r == nil {
		return
	}

	fp := &fatalPanic{value: r, stack: debug.Stack()}
	pc.fatal.CompareAndSwap(nil, fp)
	pc.program.Kill()
}

// goroutine spawns fn in a new goroutine with the panic recover wired up.
func (pc *panicCatcher) goroutine(fn func()) {
	go func() {
		defer pc.recover()

		fn()
	}()
}

// captured returns a non-nil error when any wrapped goroutine panicked.
// Call after program.Run() returns to know whether to surface the panic.
func (pc *panicCatcher) captured() error {
	fp := pc.fatal.Load()
	if fp == nil {
		return nil
	}

	return fp //nolint:wrapcheck // the panic is the error
}
