//go:build linux && privileged

package linux

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/sgnd/zoyya/internal/sensor"
)

// sortName is the name the hosts file of the client gives two addresses,
// so glibc sorts them with a UDP connect to each.
const sortName = "zoyya-sort.test"

// silentSink keeps the events, and the sockets the sensor named silent.
type silentSink struct {
	trafficSink
	smu    sync.Mutex
	silent []uint64
}

func (s *silentSink) Silent(cookies []uint64) {
	s.smu.Lock()
	defer s.smu.Unlock()
	s.silent = append(s.silent, cookies...)
}

func (s *silentSink) named() []uint64 {
	s.smu.Lock()
	defer s.smu.Unlock()
	return slices.Clone(s.silent)
}

// addressSortClient runs in a network and mount namespace of its own,
// with loopback up and a hosts file that gives sortName 127.0.0.2 and
// 127.0.0.3 (both on loopback, so no other link is needed), then
// `getent ahosts sortName`, whose glibc
// connects a UDP socket to each address and sends nothing. Then it makes
// a real TCP connection over loopback, and a UDP connect that sends, and
// says the cookies of those two.
func addressSortClient() error {
	if err := loopbackUp(); err != nil {
		return err
	}
	hosts := filepath.Join(os.Getenv("ZOYYA_SENSOR_TEST_DIR"), "hosts")
	if err := os.WriteFile(hosts, []byte("127.0.0.1 localhost\n127.0.0.2 "+sortName+"\n127.0.0.3 "+sortName+"\n"), 0o644); err != nil {
		return err
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := unix.Mount(hosts, "/etc/hosts", "", unix.MS_BIND, ""); err != nil {
		return err
	}
	out, err := exec.Command("getent", "ahosts", sortName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("getent ahosts: %v: %s", err, out)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			buf := make([]byte, 16)
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	var res clientResult
	tcp, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := unix.Connect(tcp, &unix.SockaddrInet4{Port: port, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return fmt.Errorf("tcp connect: %w", err)
	}
	if _, err := unix.Write(tcp, []byte("hello")); err != nil {
		return err
	}
	if res.TCPCookie, _, err = cookieOf(tcp); err != nil {
		return err
	}
	udp, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := unix.Connect(udp, &unix.SockaddrInet4{Port: 9, Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return fmt.Errorf("udp connect: %w", err)
	}
	if _, err := unix.Write(udp, []byte("hello")); err != nil {
		return err
	}
	if res.Cookie, _, err = cookieOf(udp); err != nil {
		return err
	}
	_ = unix.Close(tcp)
	_ = unix.Close(udp)
	res.PID = os.Getpid()
	return json.NewEncoder(os.Stdout).Encode(res)
}

// A real glibc address sort, from getent, is named silent: each UDP
// connect it made, and nothing else. A TCP connection and a UDP connect
// that sent are never named.
func TestAGlibcAddressSortIsNamedSilent(t *testing.T) {
	if _, err := exec.LookPath("getent"); err != nil {
		t.Skipf("no getent: %v", err)
	}
	path, cg := testCgroup(t)
	sink := &silentSink{trafficSink: trafficSink{chanSink: make(chanSink, 1024)}}
	s := New(Options{Cgroup: path})
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- s.Run(ctx, sink) }()
	t.Cleanup(func() {
		cancel()
		if err := <-errc; err != nil {
			t.Errorf("the sensor: %v", err)
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for !attached(s) {
		if time.Now().After(deadline) {
			t.Fatalf("the programs were not attached: %+v", s.Checks())
		}
		time.Sleep(20 * time.Millisecond)
	}
	res := client(t, cg, "addrsort", unix.CLONE_NEWNS, "ZOYYA_SENSOR_TEST_DIR="+t.TempDir())
	// The sort's connects: UDP, from getent, to the two addresses.
	var sorted []uint64
	timeout := time.After(5 * time.Second)
	for len(sorted) < 2 {
		select {
		case ev := <-sink.chanSink:
			if ev.Comm == "getent" && ev.Protocol == 17 && !ev.Send {
				sorted = append(sorted, ev.Cookie)
			}
		case <-timeout:
			t.Fatalf("the sort's UDP connects: %v; want two", sorted)
		}
	}
	deadline = time.Now().Add(5 * sensor.TrafficEvery) // named at the second read after the release
	for {
		named := sink.named()
		if slices.Contains(named, res.TCPCookie) || slices.Contains(named, res.Cookie) {
			t.Fatalf("named %v holds the TCP socket %d or the UDP socket that sent %d", named, res.TCPCookie, res.Cookie)
		}
		all := true
		for _, c := range sorted {
			all = all && slices.Contains(named, c)
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("named %v; want the sort's sockets %v (checks %+v)", named, sorted, s.Checks())
		}
		time.Sleep(200 * time.Millisecond)
	}
}
