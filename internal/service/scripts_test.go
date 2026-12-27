package service

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The package scripts remove the queue's table through zoyyad, which speaks
// netlink, not through the nft program: a machine without nft must get its
// network back on a removal without a reboot. zoyyad is still there before
// the files go (prerm, %preun), not after.
func TestPackageScriptsRemoveTheQueueTableWithoutNft(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile("../../packaging/" + p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	spec := read("rpm/zoyya.spec")
	preun, _, _ := strings.Cut(spec[strings.Index(spec, "%preun"):], "%postun")
	before := map[string]string{"deb/prerm": read("deb/prerm"), "rpm %preun": preun}
	for name, s := range before {
		if !strings.Contains(s, RemoveTableHelper) {
			t.Errorf("%s does not run %q", name, RemoveTableHelper)
		}
	}
	for name, s := range map[string]string{"deb/prerm": before["deb/prerm"], "deb/postrm": read("deb/postrm"), "rpm/zoyya.spec": spec} {
		for _, line := range strings.Split(s, "\n") {
			if f := strings.Fields(line); len(f) > 0 && !strings.HasPrefix(f[0], "#") && strings.Contains(" "+line+" ", " nft ") {
				t.Errorf("%s still needs the nft program: %q", name, line)
			}
		}
	}
}

// The helper runs on a removal only: on an upgrade zoyyad runs on, and its
// table must hold a strict mode. Each script runs with zoyyad swapped for a
// stub that records its calls, and with systemd's folder swapped for one
// that is not there, so nothing touches the machine.
func TestThePackageScriptsRunTheHelperOnARemovalOnly(t *testing.T) {
	spec, err := os.ReadFile("../../packaging/rpm/zoyya.spec")
	if err != nil {
		t.Fatal(err)
	}
	preun, _, _ := strings.Cut(string(spec)[strings.Index(string(spec), "%preun")+len("%preun"):], "%postun")
	prerm, err := os.ReadFile("../../packaging/deb/prerm")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, script, arg string
		want              bool
	}{
		{"deb prerm remove", string(prerm), "remove", true},
		{"deb prerm upgrade", string(prerm), "upgrade", false},
		{"deb prerm failed-upgrade", string(prerm), "failed-upgrade", false},
		{"rpm %preun 0", preun, "0", true},
		{"rpm %preun 1", preun, "1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			calls := filepath.Join(dir, "calls")
			stub := filepath.Join(dir, "zoyyad")
			if err := os.WriteFile(stub, []byte("#!/bin/sh\necho \"$@\" >> "+calls+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			s := strings.ReplaceAll(c.script, "/usr/libexec/zoyya/zoyyad", stub)
			s = strings.ReplaceAll(s, "/run/systemd/system", filepath.Join(dir, "no-systemd"))
			script := filepath.Join(dir, "script")
			if err := os.WriteFile(script, []byte(s), 0o755); err != nil {
				t.Fatal(err)
			}
			if b, err := exec.Command("sh", script, c.arg).CombinedOutput(); err != nil {
				t.Fatalf("%v: %s", err, b)
			}
			got, _ := os.ReadFile(calls)
			if called := strings.TrimSpace(string(got)) == RemoveTableArg; called != c.want || (len(got) > 0 && !called) {
				t.Fatalf("calls %q, want the helper called: %v", got, c.want)
			}
		})
	}
}
