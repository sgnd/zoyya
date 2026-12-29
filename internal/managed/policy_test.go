package managed

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

func TestParseReadsEverySection(t *testing.T) {
	a, b := newKey(t), newKey(t)
	data := Sign(body("p1", 3, t0,
		`policy-max-age = "30d"`,
		keysSection(a, b),
		"[settings]\nagent-read = \"off\"\n",
		"[rules]\nmode = \"silent-deny\"\n\n[[rules.rule]]\nhost = \"bad.example\"\naction = \"deny\"\n",
	), a)

	p, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != "p1" || p.Version != 3 || !p.IssuedAt.Equal(t0) || p.Admin != "Example IT" || p.MaxAge != 30*24*time.Hour {
		t.Fatalf("head %+v", p)
	}
	if len(p.Keys) != 2 || p.Keys[0].Fingerprint() != a.Public().Fingerprint() {
		t.Fatalf("keys %d", len(p.Keys))
	}
	if v := p.Settings["agent-read"]; v.Text != "off" {
		t.Fatalf("settings %+v", p.Settings)
	}
	if p.Rules.Mode != rules.ModeSilentDeny || len(p.Rules.Rules) != 1 || p.Rules.Rules[0].Origin != rules.OriginManaged {
		t.Fatalf("rules %+v", p.Rules)
	}
	if !bytes.Equal(p.Raw(), data) {
		t.Fatal("Raw is not the file read")
	}
}

func TestParseWithoutOptionalSections(t *testing.T) {
	p, err := Parse(Sign(body("p1", 1, t0), newKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if p.Keys != nil || p.MaxAge != 0 || len(p.Rules.Rules) != 0 || len(p.Settings) != 0 {
		t.Fatalf("%+v", p)
	}
}

func TestParseRefuses(t *testing.T) {
	k := newKey(t)
	good := Sign(body("p1", 1, t0), k)
	head, rest, _ := bytes.Cut(good, []byte("\n"))
	sigLine, _, _ := bytes.Cut(rest, []byte("\n"))
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)

	cases := map[string][]byte{
		"empty":             nil,
		"no header":         body("p1", 1, t0),
		"newer format":      append([]byte("zoyya-policy 2\n"), rest...),
		"no signature":      append(append(head, '\n', '\n'), body("p1", 1, t0)...),
		"no blank line":     append(append(append(head, '\n'), sigLine...), '\n'),
		"same key twice":    append(append(append(append(head, '\n'), sigLine...), '\n'), rest...),
		"other alg":         bytes.Replace(good, []byte(" "+Alg+" "), []byte(" ed25519 "), 1),
		"bad base64":        bytes.Replace(good, sigLine[len(sigLine)-8:], []byte("!!!!!!!!"), 1),
		"not UTF-8":         append(bytes.Clone(good), 0xff),
		"too large":         Sign(append(body("p1", 1, t0), bytes.Repeat([]byte("# filler\n"), MaxPolicyBytes/9)...), k),
		"too deep":          Sign(body("p1", 1, t0, "x = "+deep), k),
		"unknown key":       Sign(body("p1", 1, t0, `colour = "red"`), k),
		"no id":             Sign([]byte("version = 1\nissued-at = \"2026-12-28T10:00:00Z\"\nadmin = \"A\"\n"), k),
		"bad id":            Sign(body("p 1", 1, t0), k),
		"version 0":         Sign(body("p1", 0, t0), k),
		"version as text":   Sign(bytes.Replace(body("p1", 1, t0), []byte("version = 1"), []byte(`version = "1"`), 1), k),
		"no offset":         Sign(bytes.Replace(body("p1", 1, t0), []byte("Z\""), []byte("\""), 1), k),
		"no admin":          Sign(bytes.Replace(body("p1", 1, t0), []byte("admin = \"Example IT\"\n"), nil, 1), k),
		"admin control":     Sign(bytes.Replace(body("p1", 1, t0), []byte("Example IT"), []byte(`Example\u001bIT`), 1), k),
		"max-age not span":  Sign(body("p1", 1, t0, `policy-max-age = "never"`), k),
		"one key":           Sign(body("p1", 1, t0, keysSection(k)), k),
		"same key in keys":  Sign(body("p1", 1, t0, keysSection(k, k)), k),
		"private in keys":   Sign(body("p1", 1, t0, "[keys]\nadmin = [\""+k.Marshal()+"\", \""+newKey(t).Public().String()+"\"]"), k),
		"keys unknown key":  Sign(body("p1", 1, t0, keysSection(k, newKey(t))+"\nextra = 1"), k),
		"bad setting":       Sign(body("p1", 1, t0, "[settings]\nagent-read = \"maybe\""), k),
		"unknown setting":   Sign(body("p1", 1, t0, "[settings]\ncolour = \"red\""), k),
		"bad rule":          Sign(body("p1", 1, t0, "[[rules.rule]]\nhost = \"x.example\"\naction = \"maybe\""), k),
		"rules not a table": Sign(body("p1", 1, t0, `rules = "all"`), k),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse(data)
			wantCode(t, err, out.ManagedInvalid)
		})
	}
}

// Each bound of a policy takes its limit and refuses one more: the file
// size (1 MiB), the signatures (8), the admin text (128 bytes) and the keys
// to pin (16).
func TestParseBounds(t *testing.T) {
	ks := newKeys(t, 17)
	k := ks[0]
	// sized is a policy signed by k of exactly n bytes: a comment fills it.
	sized := func(n int) []byte {
		head := len(Sign(body("p1", 1, t0), k))
		return Sign(body("p1", 1, t0, "#"+strings.Repeat("x", n-head-2)), k)
	}
	admin := func(n int) []byte {
		return Sign(bytes.Replace(body("p1", 1, t0), []byte("Example IT"), bytes.Repeat([]byte("a"), n), 1), k)
	}
	cases := []struct {
		name string
		make func(n int) []byte
		max  int
		want string
	}{
		{"size", sized, 1 << 20, "larger than"},
		{"signatures", func(n int) []byte { return Sign(body("p1", 1, t0), ks[:n]...) }, 8, "more than 8 signatures"},
		{"admin", admin, 128, "admin: up to 128 bytes"},
		{"keys", func(n int) []byte { return Sign(body("p1", 1, t0, keysSection(ks[:n]...)), k) }, 16, "keys.admin must list"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			at := c.make(c.max)
			if c.name == "size" && len(at) != c.max {
				t.Fatalf("the file is %d bytes, want %d", len(at), c.max)
			}
			if _, err := Parse(at); err != nil {
				t.Fatalf("at the bound: %v", err)
			}
			_, err := Parse(c.make(c.max + 1))
			wantMessage(t, err, out.ManagedInvalid, c.want)
		})
	}
}

// A fault in [keys] names the entry, counted from 1.
func TestParseNamesTheKeyEntry(t *testing.T) {
	k := newKey(t)
	pub := k.Public().String()
	for _, c := range []struct {
		name, keys, want string
	}{
		{"not text", "[keys]\nadmin = [\"" + pub + "\", 7]", "keys.admin 2 is not text"},
		{"not a key", "[keys]\nadmin = [\"" + pub + "\", \"x\"]", "keys.admin 2: "},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(Sign(body("p1", 1, t0, c.keys), k))
			wantMessage(t, err, out.ManagedInvalid, c.want)
		})
	}
}

// Sign takes any body, also one shorter than the header it signs with.
func TestSignAShortBody(t *testing.T) {
	k := newKey(t)
	data := Sign([]byte("x"), k)
	lines := strings.Split(string(data), "\n")
	if len(lines) != 4 || lines[0] != header || lines[2] != "" || lines[3] != "x" {
		t.Fatalf("signed file %.120q", data)
	}
	s, err := parseSigLine(lines[1])
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().verify(message(s.fp, []byte("x")), s.sig) {
		t.Fatal("the signature of a short body does not check")
	}
}

func TestSignatureCoversHeadAndKey(t *testing.T) {
	a, b := newKey(t), newKey(t)
	data := Sign(body("p1", 1, t0), a)
	// The same signature, said to be b's: the message names the key, so it
	// does not verify for b even if b were pinned.
	swapped := bytes.Replace(data, []byte(a.Public().Fingerprint()), []byte(b.Public().Fingerprint()), 1)
	p, err := Parse(swapped)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, p.Check(pins(a, b)), out.ManagedInvalid)

	// One changed byte of the body.
	tampered := bytes.Replace(data, []byte("version = 1"), []byte("version = 9"), 1)
	p, err = Parse(tampered)
	if err != nil {
		t.Fatal(err)
	}
	wantCode(t, p.Check(pins(a, b)), out.ManagedInvalid)
}

func TestCheck(t *testing.T) {
	a, b, c, d := newKey(t), newKey(t), newKey(t), newKey(t)
	pinned := pins(a, b)
	cases := []struct {
		name string
		data []byte
		ok   bool
	}{
		{"one pinned key", Sign(body("p", 2, t0), a), true},
		{"the other pinned key", Sign(body("p", 2, t0), b), true},
		{"a key that is not pinned", Sign(body("p", 2, t0), c), false},
		{"a pinned and an unknown key", Sign(body("p", 2, t0), c, a), true},
		{"the same key set, one signature", Sign(body("p", 2, t0, keysSection(b, a)), a), true},
		{"a new key set, one signature", Sign(body("p", 2, t0, keysSection(a, c)), a), false},
		{"a new key set, signed by the stolen key and the new one", Sign(body("p", 2, t0, keysSection(c, d)), a, c), false},
		{"a new key set, two pinned signatures and none of the new set", Sign(body("p", 2, t0, keysSection(c, d)), a, b), false},
		{"a new key set, two pinned signatures and a new key", Sign(body("p", 2, t0, keysSection(c, d)), a, b, c), true},
		{"a new key set that keeps a signer", Sign(body("p", 2, t0, keysSection(b, c)), a, b), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Parse(tc.data)
			if err != nil {
				t.Fatal(err)
			}
			err = p.Check(pinned)
			if tc.ok && err != nil {
				t.Fatal(err)
			}
			if !tc.ok {
				wantCode(t, err, out.ManagedInvalid)
			}
		})
	}
}

func FuzzParse(f *testing.F) {
	k, err := NewKey()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(Sign(body("p1", 1, t0, "[rules]\nmode = \"ask\""), k))
	f.Add([]byte("zoyya-policy 1\n\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Parse(data)
		if err != nil {
			return
		}
		if p.Version < 1 || p.ID == "" || p.Admin == "" {
			t.Fatalf("a parsed policy breaks its own rules: %+v", p)
		}
	})
}
