package service

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Notifier sends systemd the state of zoyyad (Type=notify): that it is
// ready, that it stops, and the watchdog's ping. Outside systemd, or under a
// unit that asks for none of it, every call does nothing.
type Notifier struct {
	socket string        // $NOTIFY_SOCKET; "" outside systemd
	every  time.Duration // half the watchdog's time; 0 when there is none
}

// NotifierFromEnv reads the notify socket and the watchdog's time from the
// environment systemd gives zoyyad. The watchdog's time counts only when
// $WATCHDOG_PID is unset or names this process, as sd_watchdog_enabled
// reads it. lookup is os.LookupEnv; a test gives its own.
func NotifierFromEnv(lookup func(string) (string, bool), pid int) Notifier {
	n := Notifier{}
	if s, ok := lookup("NOTIFY_SOCKET"); ok && (strings.HasPrefix(s, "/") || strings.HasPrefix(s, "@")) {
		n.socket = s
	}
	usec, ok := lookup("WATCHDOG_USEC")
	if !ok {
		return n
	}
	if p, set := lookup("WATCHDOG_PID"); set && p != strconv.Itoa(pid) {
		return n
	}
	if us, err := strconv.ParseUint(usec, 10, 63); err == nil && us > 0 {
		n.every = time.Duration(us/2) * time.Microsecond
	}
	return n
}

// Watchdog is how often Ping must run: half of WatchdogSec, or 0 when the
// unit has no watchdog.
func (n Notifier) Watchdog() time.Duration {
	if n.socket == "" {
		return 0
	}
	return n.every
}

// Ready tells systemd zoyyad is ready: its socket answers.
func (n Notifier) Ready() error { return n.send("READY=1") }

// Stopping tells systemd zoyyad stops on its own, so systemd does not take
// the exit for a crash while it waits.
func (n Notifier) Stopping() error { return n.send("STOPPING=1") }

// Ping is the watchdog's ping.
func (n Notifier) Ping() error { return n.send("WATCHDOG=1") }

// PingUntil pings the watchdog every Watchdog() until ctx ends. It returns at
// once when the unit has no watchdog. A ping that fails is tried again at
// the next tick; systemd restarts zoyyad when pings stop coming.
func (n Notifier) PingUntil(ctx context.Context) {
	every := n.Watchdog()
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_ = n.Ping()
		}
	}
}

func (n Notifier) send(state string) error {
	if n.socket == "" {
		return nil
	}
	// A name that starts with "@" is an abstract socket; Go's net package
	// reads it so on Linux.
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: n.socket, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		return err
	}
	_, err = c.Write([]byte(state))
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return errors.New("systemd did not take the message in time")
	}
	return err
}
