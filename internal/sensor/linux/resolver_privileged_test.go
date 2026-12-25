//go:build linux && privileged

package linux

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// The accounts of the resolver test: none is in /etc/passwd, and none is
// root, so the test needs no account of the machine.
const (
	testResolverUID = 60_001
	testClientUID   = 60_002
	testFlooderUID  = 60_003
)

// The environment of the varlink helpers: the socket, and how many
// requests a client sends.
const (
	varlinkSocketEnv = "ZOYYA_SENSOR_TEST_VARLINK_SOCKET"
	varlinkCountEnv  = "ZOYYA_SENSOR_TEST_VARLINK_COUNT"
)

// varlinkServer answers each request on each stream of the socket with
// varlinkReply, as systemd-resolved does, until it is killed.
func varlinkServer() error {
	path := os.Getenv(varlinkSocketEnv)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o777); err != nil {
		return err
	}
	fmt.Println("ready")
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			// A send that is not a varlink message, as a resolver's log or
			// bus streams carry: the program must not copy it.
			if _, err := c.Write([]byte("not varlink\n")); err != nil {
				return
			}
			r := bufio.NewReader(c)
			for {
				if _, err := r.ReadBytes(0); err != nil {
					return
				}
				if _, err := c.Write([]byte(varlinkReply)); err != nil {
					return
				}
			}
		}()
	}
}

// varlinkClient sends varlinkRequest the given number of times on one
// stream and reads each reply, then prints its PID.
func varlinkClient() error {
	n, err := strconv.Atoi(os.Getenv(varlinkCountEnv))
	if err != nil {
		return err
	}
	c, err := net.Dial("unix", os.Getenv(varlinkSocketEnv))
	if err != nil {
		return err
	}
	defer c.Close()
	r := bufio.NewReader(c)
	for range n {
		if _, err := c.Write([]byte(varlinkRequest)); err != nil {
			return err
		}
		if _, err := r.ReadBytes(0); err != nil {
			return err
		}
	}
	fmt.Println(os.Getpid())
	return nil
}

func asAccount(cmd *exec.Cmd, uid uint32) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, NoSetGroups: true}}
}

// The resolver program, on the running kernel: a request to a process of
// a resolver's account and the reply on the same stream reach the DNS
// ring, both charged to the asking program's account, the request with
// the program's PID. An account that floods the resolver goes past its
// own budget only: the other program's request and reply still arrive.
func TestTheResolverProgramChargesTheAskingProgram(t *testing.T) {
	spec, err := collectionSpec()
	if errors.Is(err, os.ErrNotExist) {
		requireObjects(t)
	}
	if err != nil {
		t.Fatal(err)
	}
	var objs struct {
		Prog     *ebpf.Program `ebpf:"zoyya_resolver"`
		Events   *ebpf.Map     `ebpf:"dns_events"`
		UIDs     *ebpf.Map     `ebpf:"resolver_uids"`
		Accounts *ebpf.Map     `ebpf:"dns_accounts"`
	}
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		t.Fatalf("the kernel refused the resolver program: %v", err)
	}
	defer objs.Prog.Close()
	defer objs.Events.Close()
	defer objs.UIDs.Close()
	defer objs.Accounts.Close()
	if err := objs.UIDs.Put(uint32(testResolverUID), uint8(1)); err != nil {
		t.Fatal(err)
	}
	l, err := link.AttachTracing(link.TracingOptions{Program: objs.Prog})
	if err != nil {
		t.Fatalf("attaching the resolver program: %v", err)
	}
	defer l.Close()
	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()

	dir, bin := publicCopy(t)
	// The resolver's account makes its socket here, so the folder is open
	// to every account.
	sockDir := filepath.Join(dir, "resolve")
	if err := os.Mkdir(sockDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sockDir, 0o777); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(sockDir, "resolve.sock")
	server := exec.Command(bin, "-test.run=^$")
	server.Env = append(withMode("varlinkserver"), varlinkSocketEnv+"="+sock)
	server.Stderr = os.Stderr
	asAccount(server, testResolverUID)
	out, err := server.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = server.Process.Kill()
		_ = server.Wait()
	}()
	if line, err := bufio.NewReader(out).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("the server: %q, %v", line, err)
	}
	client := func(uid uint32, n int) uint32 {
		t.Helper()
		c := exec.Command(bin, "-test.run=^$")
		c.Env = append(withMode("varlinkclient"), varlinkSocketEnv+"="+sock, varlinkCountEnv+"="+strconv.Itoa(n))
		c.Stderr = os.Stderr
		asAccount(c, uid)
		b, err := c.Output()
		if err != nil {
			t.Fatalf("the client of account %d: %v", uid, err)
		}
		pid, err := strconv.ParseUint(string(b[:len(b)-1]), 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		return uint32(pid)
	}
	client(testFlooderUID, 2*dnsRecords)
	pid := client(testClientUID, 1)

	rd.SetDeadline(time.Now().Add(2 * time.Second))
	var rec ringbuf.Record
	var request, reply bool
	var stream uint64
	for !reply {
		if err := rd.ReadInto(&rec); err != nil {
			t.Fatalf("reading the ring: %v (request seen: %v)", err, request)
		}
		if len(rec.RawSample) != resolverRecordSize {
			continue
		}
		v, err := decodeResolver(rec.RawSample)
		if err != nil {
			t.Fatal(err)
		}
		if v.UID != testClientUID {
			continue
		}
		if !v.Request && string(v.Data) != varlinkReply {
			t.Fatalf("a send that is not varlink was copied: %q", v.Data)
		}
		switch {
		case v.Request:
			if v.Client.PID != pid || string(v.Data) != varlinkRequest {
				t.Fatalf("the request: %+v, want PID %d", v, pid)
			}
			request, stream = true, v.Stream
		default:
			if !request || v.Stream != stream || string(v.Data) != varlinkReply || v.Cut {
				t.Fatalf("the reply: %+v, request seen %v, stream %d", v, request, stream)
			}
			reply = true
		}
	}
	var flooder, asker dnsAccount
	if err := objs.Accounts.Lookup(uint32(testFlooderUID), &flooder); err != nil {
		t.Fatal(err)
	}
	if err := objs.Accounts.Lookup(uint32(testClientUID), &asker); err != nil {
		t.Fatal(err)
	}
	if flooder.Over == 0 || asker.Over != 0 || asker.Full != 0 {
		t.Fatalf("the flooder %+v, the asking program %+v", flooder, asker)
	}
	// The resolver's own account is charged nothing.
	var resolver dnsAccount
	if err := objs.Accounts.Lookup(uint32(testResolverUID), &resolver); err == nil && resolver.N != 0 {
		t.Fatalf("the resolver's account %+v", resolver)
	}
}
