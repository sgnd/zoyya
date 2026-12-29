package managed

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/out"
)

// t0 is the issued-at of the first policy of a test.
var t0 = time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)

// The device clock of the tests: a day after t0.
func init() { clock = func() time.Time { return t0.Add(24 * time.Hour) } }

func newKey(t testing.TB) *PrivateKey {
	t.Helper()
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// body is a policy body of version v issued at, with extra lines after the
// head.
func body(id string, v int, at time.Time, extra ...string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "id = %q\nversion = %d\nissued-at = %q\nadmin = \"Example IT\"\n", id, v, at.Format(time.RFC3339))
	for _, e := range extra {
		b.WriteString(e)
		b.WriteString("\n")
	}
	return []byte(b.String())
}

// keysSection is a [keys] table that pins the public keys of ks.
func keysSection(ks ...*PrivateKey) string {
	var q []string
	for _, k := range ks {
		q = append(q, fmt.Sprintf("%q", k.Public().String()))
	}
	return "[keys]\nadmin = [" + strings.Join(q, ", ") + "]"
}

func pins(ks ...*PrivateKey) []PublicKey {
	var p []PublicKey
	for _, k := range ks {
		p = append(p, k.Public())
	}
	return p
}

// wantCode fails unless err is an *out.Error with code c.
func wantCode(t *testing.T, err error, c out.Code) {
	t.Helper()
	var e *out.Error
	if !errors.As(err, &e) || e.Code != string(c) {
		t.Fatalf("err %v, want %s", err, c)
	}
	if e.Hint == "" {
		t.Fatalf("%s has no hint", c)
	}
}

// wantMessage fails unless err is an *out.Error with code c whose message
// holds part.
func wantMessage(t *testing.T, err error, c out.Code, part string) {
	t.Helper()
	wantCode(t, err, c)
	var e *out.Error
	errors.As(err, &e)
	if !strings.Contains(e.Message, part) {
		t.Fatalf("message %q, want it to hold %q", e.Message, part)
	}
}

// newKeys makes n signing keys.
func newKeys(t testing.TB, n int) []*PrivateKey {
	t.Helper()
	ks := make([]*PrivateKey, n)
	for i := range ks {
		ks[i] = newKey(t)
	}
	return ks
}
