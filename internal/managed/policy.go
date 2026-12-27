package managed

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/sgnd/zoyya/internal/config"
	"github.com/sgnd/zoyya/internal/out"
	"github.com/sgnd/zoyya/internal/rules"
)

// The bounds of a policy file. A policy holds a few hundred rules; these
// leave room and keep a hostile file from costing more than a rules file.
const (
	MaxPolicyBytes = 1 << 20
	MaxSignatures  = 8
	MaxKeys        = 16
	MinKeys        = 2
	maxAdminBytes  = 128
)

// header is the first line of a policy file, with its format number.
const (
	headerWord = "zoyya-policy"
	header     = headerWord + " 1"
	sigWord    = "signature"
)

// The hints of the two codes, from the spec.
const (
	hintInvalid  = "run `zoyya service policy check FILE` to see why; the held policy stays active"
	hintOutdated = "the held policy is newer; run `zoyya service policy list`"
)

func invalid(format string, a ...any) *out.Error {
	return out.Errf(out.ManagedInvalid, hintInvalid, format, a...)
}

func outdated(format string, a ...any) *out.Error {
	return out.Errf(out.ManagedOutdated, hintOutdated, format, a...)
}

var idShape = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Policy is one signed managed policy, read and bounded, not yet checked
// against the pinned keys (Check does that).
type Policy struct {
	ID       string
	Version  int64
	IssuedAt time.Time
	Admin    string        // who manages the device, named in the hints
	MaxAge   time.Duration // policy-max-age; 0: no limit
	// Keys is the [keys] section: the admin keys a device pins once this
	// policy applies. nil: the policy keeps the pinned keys.
	Keys     []PublicKey
	Rules    rules.Set // every rule of origin managed
	Settings map[string]config.Value

	sigs []signature
	body []byte
	raw  []byte
}

type signature struct {
	fp  string
	sig []byte
}

// Raw is the file as read.
func (p *Policy) Raw() []byte { return bytes.Clone(p.raw) }

// message is what the key with fingerprint fp signs: the header, the
// algorithm and the key, then the body. Naming the key and the algorithm
// keeps a signature from being read as another key's or another scheme's.
func message(fp string, body []byte) []byte {
	m := make([]byte, 0, len(header)+len(Alg)+len(fp)+len(body)+3)
	m = append(m, header+"\n"+Alg+" "+fp+"\n"...)
	return append(m, body...)
}

// Sign makes a signed policy file of body, one signature per key. It runs
// on the admin's machine, never on a managed device.
func Sign(body []byte, keys ...*PrivateKey) []byte {
	var b bytes.Buffer
	b.WriteString(header + "\n")
	for _, k := range keys {
		fp := k.Public().Fingerprint()
		fmt.Fprintf(&b, "%s %s %s %s\n", sigWord, Alg, fp, base64.StdEncoding.EncodeToString(k.sign(message(fp, body))))
	}
	b.WriteString("\n")
	b.Write(body)
	return b.Bytes()
}

// Parse reads a signed policy file:
//
//	zoyya-policy 1
//	signature ed25519+ml-dsa-65 sha256:<hex> <base64>
//	(one line per signature, up to MaxSignatures)
//	(a blank line)
//	<the body: TOML>
//
// The body has id, version, issued-at (RFC 3339 with an offset), admin, an
// optional policy-max-age, and the optional tables [keys] (admin = the
// public keys to pin, MinKeys to MaxKeys), [settings] (as config.toml) and
// [rules] (as rules.toml: mode and [[rules.rule]]). Every fault is
// MANAGED_INVALID.
func Parse(data []byte) (*Policy, error) {
	if len(data) > MaxPolicyBytes {
		return nil, invalid("the policy is larger than %d bytes", MaxPolicyBytes)
	}
	if !utf8.Valid(data) {
		return nil, invalid("the policy is not valid UTF-8")
	}
	first, rest, ok := bytes.Cut(data, []byte("\n"))
	switch {
	case string(first) == header:
	case bytes.HasPrefix(first, []byte(headerWord+" ")):
		return nil, invalid("the policy is format %.10q; this zoyya reads format 1: update zoyya", bytes.TrimPrefix(first, []byte(headerWord+" ")))
	default:
		return nil, invalid("the policy does not start with %q", header)
	}
	p := &Policy{raw: bytes.Clone(data)}
	seen := map[string]bool{}
	for {
		var line []byte
		line, rest, ok = bytes.Cut(rest, []byte("\n"))
		if !ok {
			return nil, invalid("the signatures are not followed by a blank line")
		}
		if len(line) == 0 {
			break
		}
		s, err := parseSigLine(string(line))
		if err != nil {
			return nil, err
		}
		if seen[s.fp] {
			return nil, invalid("key %s signs twice", s.fp)
		}
		seen[s.fp] = true
		if p.sigs = append(p.sigs, s); len(p.sigs) > MaxSignatures {
			return nil, invalid("more than %d signatures", MaxSignatures)
		}
	}
	if len(p.sigs) == 0 {
		return nil, invalid("the policy is not signed")
	}
	p.body = rest
	if err := p.readBody(); err != nil {
		return nil, err
	}
	return p, nil
}

func parseSigLine(line string) (signature, error) {
	f := strings.Split(line, " ")
	if len(f) != 4 || f[0] != sigWord {
		return signature{}, invalid("a signature line is %q", sigWord+" "+Alg+" sha256:<hex> <base64>")
	}
	if f[1] != Alg {
		return signature{}, invalid("a signature uses %.40q; this zoyya knows %s", f[1], Alg)
	}
	if !fingerprintShape.MatchString(f[2]) {
		return signature{}, invalid("%.80q is not a key fingerprint", f[2])
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(f[3])
	if err != nil || len(sig) != sigSize {
		return signature{}, invalid("the signature of key %s is not %d bytes of base64", f[2], sigSize)
	}
	return signature{fp: f[2], sig: sig}, nil
}

var fingerprintShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// The keys of the body.
var bodyKeys = []string{"id", "version", "issued-at", "admin", "policy-max-age", "keys", "settings", "rules"}

func (p *Policy) readBody() error {
	// The guard every TOML file of zoyya runs: size, nesting and key length.
	if err := rules.CheckShape(p.body); err != nil {
		return invalid("%v", err)
	}
	var raw map[string]any
	if _, err := toml.Decode(string(p.body), &raw); err != nil {
		return invalid("the body is not TOML: %v", err)
	}
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		if !slices.Contains(bodyKeys, k) {
			return invalid("unknown key %.40q", k)
		}
	}
	var err error
	if p.ID, err = text(raw, "id"); err != nil {
		return err
	}
	if !idShape.MatchString(p.ID) {
		return invalid("id %.70q: letters, digits, '.', '_' and '-', up to 64", p.ID)
	}
	v, ok := raw["version"].(int64)
	if !ok || v < 1 {
		return invalid("version must be a whole number from 1 up")
	}
	p.Version = v
	at, err := text(raw, "issued-at")
	if err != nil {
		return err
	}
	if p.IssuedAt, err = time.Parse(time.RFC3339, at); err != nil {
		return invalid("issued-at %.40q is not a time such as 2026-12-28T10:00:00Z", at)
	}
	p.IssuedAt = p.IssuedAt.UTC()
	if p.Admin, err = text(raw, "admin"); err != nil {
		return err
	}
	if len(p.Admin) > maxAdminBytes || strings.ContainsFunc(p.Admin, unicode.IsControl) {
		return invalid("admin: up to %d bytes, no control characters", maxAdminBytes)
	}
	if _, set := raw["policy-max-age"]; set {
		s, err := text(raw, "policy-max-age")
		if err != nil {
			return err
		}
		e, perr := rules.ParseExpiry(s)
		if perr != nil || e.Kind != rules.ExpiresAfter {
			return invalid("policy-max-age %.40q is not a span such as 30d", s)
		}
		p.MaxAge = e.Span
	}
	if t, set := raw["keys"]; set {
		if err := p.readKeys(t); err != nil {
			return err
		}
	}
	if t, set := raw["settings"]; set {
		b, err := section(t, "settings")
		if err != nil {
			return err
		}
		if p.Settings, err = config.ParseManagedSettings(b); err != nil {
			return invalid("settings: %v", err)
		}
	}
	if t, set := raw["rules"]; set {
		b, err := section(t, "rules")
		if err != nil {
			return err
		}
		if p.Rules, err = rules.ParseAs(b, rules.OriginManaged); err != nil {
			return invalid("rules: %v", err)
		}
	}
	return nil
}

func text(raw map[string]any, key string) (string, error) {
	s, ok := raw[key].(string)
	if !ok || s == "" {
		return "", invalid("%s must be text and is required", key)
	}
	return s, nil
}

// section writes a table of the body back as a file of its own, so the
// parser of that file (config.toml, rules.toml) reads it.
func section(v any, name string) ([]byte, error) {
	t, ok := v.(map[string]any)
	if !ok {
		return nil, invalid("%s must be a table", name)
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(t); err != nil {
		return nil, invalid("%s: %v", name, err)
	}
	return b.Bytes(), nil
}

func (p *Policy) readKeys(v any) error {
	t, ok := v.(map[string]any)
	if !ok {
		return invalid("keys must be a table")
	}
	for k := range t {
		if k != "admin" {
			return invalid("keys: unknown key %.40q", k)
		}
	}
	list, ok := t["admin"].([]any)
	if !ok || len(list) < MinKeys || len(list) > MaxKeys {
		return invalid("keys.admin must list %d to %d public keys", MinKeys, MaxKeys)
	}
	seen := map[string]bool{}
	for i, e := range list {
		s, ok := e.(string)
		if !ok {
			return invalid("keys.admin %d is not text", i+1)
		}
		k, err := ParsePublicKey(s)
		if err != nil {
			return invalid("keys.admin %d: %v", i+1, err)
		}
		if seen[k.Fingerprint()] {
			return invalid("keys.admin lists key %s twice", k.Fingerprint())
		}
		seen[k.Fingerprint()] = true
		p.Keys = append(p.Keys, k)
	}
	return nil
}

// Check verifies p against the pinned keys. It needs a good signature of a
// pinned key. A signature of a key that is not pinned is passed over (a
// policy may be signed by the next keys too); one of a pinned key that does
// not verify fails the policy. A policy whose [keys] section changes the
// pinned set needs good signatures of two pinned keys, so one stolen key
// cannot hand the device to its thief, and a good signature of a key of the
// new set, so a typo in [keys] cannot leave the device with keys nobody
// holds.
func (p *Policy) Check(pinned []PublicKey) error {
	byFP := make(map[string]PublicKey, len(pinned))
	for _, k := range pinned {
		byFP[k.Fingerprint()] = k
	}
	good := 0
	for _, s := range p.sigs {
		k, ok := byFP[s.fp]
		if !ok {
			continue
		}
		if !k.verify(message(s.fp, p.body), s.sig) {
			return invalid("the signature of pinned key %s does not check", s.fp)
		}
		good++
	}
	if good == 0 {
		return invalid("the policy is signed by no pinned key")
	}
	if p.Keys != nil && !sameKeys(p.Keys, pinned) && good < 2 {
		return invalid("a change to the pinned keys needs the signatures of two pinned keys; it has %d", good)
	}
	if p.Keys != nil && !sameKeys(p.Keys, pinned) && !p.signedByOneOf(p.Keys) {
		return invalid("a change to the pinned keys needs a signature of a key of the new set")
	}
	return nil
}

// signedByOneOf reports whether a key of ks signs p with a good signature.
func (p *Policy) signedByOneOf(ks []PublicKey) bool {
	for _, k := range ks {
		fp := k.Fingerprint()
		for _, s := range p.sigs {
			if s.fp == fp && k.verify(message(fp, p.body), s.sig) {
				return true
			}
		}
	}
	return false
}

func sameKeys(a, b []PublicKey) bool {
	return slices.Equal(fingerprints(a), fingerprints(b))
}

// fingerprints are the sorted fingerprints of ks.
func fingerprints(ks []PublicKey) []string {
	f := make([]string, len(ks))
	for i, k := range ks {
		f[i] = k.Fingerprint()
	}
	slices.Sort(f)
	return f
}
