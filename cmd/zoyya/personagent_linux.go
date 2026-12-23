package main

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

// pkttyagent is polkit's agent for a terminal. It is taken from the system's
// folder only, never from $PATH.
const pkttyagent = "/usr/bin/pkttyagent"

// personAgent starts polkit's terminal agent for this process, so that
// zoyyad's person check can ask for an admin's password on this terminal.
// It is a fallback: a desktop's own agent in this session is asked first. It
// waits, at most two seconds, until the agent says it is registered, and
// returns the function that stops it. Where pkttyagent is not there or does
// not start, nothing runs: zoyyad then asks for a typed code instead.
func personAgent() (stop func()) {
	fi, err := os.Stat(pkttyagent)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&0o111 == 0 {
		return func() {}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return func() {}
	}
	defer r.Close()
	// The agent registers for its parent, this process, and closes fd 3
	// once it has.
	cmd := exec.Command(pkttyagent, "--fallback", "--notify-fd", "3")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin"}
	cmd.ExtraFiles = []*os.File{w}
	err = cmd.Start()
	w.Close()
	if err != nil {
		return func() {}
	}
	registered := make(chan struct{})
	go func() {
		var b [1]byte
		_, _ = r.Read(b[:]) // EOF once the agent closed fd 3, or exited
		close(registered)
	}()
	select {
	case <-registered:
	case <-time.After(2 * time.Second):
	}
	return func() {
		// SIGTERM lets pkttyagent put the terminal back as it was.
		_ = cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
}
