package service

import (
	"os"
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
