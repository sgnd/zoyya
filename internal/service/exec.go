package service

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode"
)

// Exec is the System of the computer: it runs systemctl and journalctl from
// the system's own folders, never through a shell and never from $PATH, with
// a plain environment.
type Exec struct{}

// systemDirs are the only folders a system command is taken from.
var systemDirs = []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"}

// maxLine bounds one line Lines reads; a longer line ends the read.
const maxLine = 1 << 20

func command(ctx context.Context, name string, args []string) (*exec.Cmd, error) {
	for _, d := range systemDirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			cmd := exec.CommandContext(ctx, p, args...)
			cmd.Env = []string{"PATH=" + strings.Join(systemDirs, ":"), "LC_ALL=C", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER="}
			return cmd, nil
		}
	}
	return nil, fmt.Errorf("%s is not on this system", name)
}

// Output runs name and returns its standard output. A failure carries the
// first line of its error output, made safe to print.
func (Exec) Output(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd, err := command(ctx, name, args)
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limited{w: &stderr, n: 4096}
	o, err := cmd.Output()
	if err != nil {
		if line := firstLine(stderr.String()); line != "" {
			err = fmt.Errorf("%w: %s", err, line)
		}
	}
	return o, err
}

// Lines runs name and gives each line of its standard output to each.
func (Exec) Lines(ctx context.Context, each func([]byte) error, name string, args ...string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd, err := command(ctx, name, args)
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limited{w: &stderr, n: 4096}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64*1024), maxLine)
	var stop error
	for sc.Scan() {
		if stop = each(sc.Bytes()); stop != nil {
			break
		}
	}
	if stop == nil {
		stop = sc.Err()
	}
	cancel() // a reader that stopped early ends the command
	werr := cmd.Wait()
	switch {
	case stop != nil:
		return stop
	case werr != nil && ctx.Err() == nil:
		if line := firstLine(stderr.String()); line != "" {
			return fmt.Errorf("%w: %s", werr, line)
		}
		return werr
	}
	return nil
}

// limited keeps at most n bytes and drops the rest.
type limited struct {
	w *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// firstLine is the first line of s that is not empty, with every control
// character made a question mark and at most 200 bytes long.
func firstLine(s string) string {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		l = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return '?'
			}
			return r
		}, l)
		if len(l) > 200 {
			l = strings.ToValidUTF8(l[:200], "") + "..."
		}
		return l
	}
	return ""
}
