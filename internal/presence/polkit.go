package presence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ActionID is the polkit action of the person check. Its file is Policy.
const ActionID = "io.github.sgnd.zoyya.confirm"

// MinPolkit is the oldest polkit whose check of a root caller asks: polkit
// 125 added the flag that checks root too (POLKIT_CHECK_AUTHORIZATION_FLAGS_
// ALWAYS_CHECK). An older polkit answers yes for root without asking, and
// ignores the flag.
const MinPolkit = 125

// The flags of CheckAuthorization: allow user interaction, and check root
// against the policy too.
const checkFlags = 1 | 2

// Subject is the process polkit checks: the caller's own, by id, start time
// and account.
type Subject struct {
	PID   int32
	Start uint64
	UID   uint32
}

// Answer is polkit's answer to one check.
type Answer struct {
	// Authorized: polkit said yes.
	Authorized bool
	// Challenge: polkit would ask, and no agent of polkit answered for the
	// subject or its session.
	Challenge bool
}

// ErrActionUnknown says polkit does not know ActionID: its file is not
// installed where this polkit reads actions.
var ErrActionUnknown = errors.New("polkit does not know zoyya's action")

// Bus is polkit on the system bus.
type Bus interface {
	// Version is polkit's BackendVersion, such as "126".
	Version(ctx context.Context) (string, error)
	// Check asks polkit whether s may run ActionID, with user interaction
	// and the root check. message is what polkit shows the person.
	Check(ctx context.Context, s Subject, message, cancelID string) (Answer, error)
}

// Runner runs a system program and returns its standard output.
type Runner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Busctl reaches polkit through systemd's busctl, which zoyyad runs from the
// system's folders, without a shell. Every argument is passed as its own
// word, after the method's signature, so none is read as an option.
type Busctl struct {
	Run Runner
}

const (
	polkitName  = "org.freedesktop.PolicyKit1"
	polkitPath  = "/org/freedesktop/PolicyKit1/Authority"
	polkitIface = "org.freedesktop.PolicyKit1.Authority"
)

// Version reads polkit's BackendVersion.
func (b Busctl) Version(ctx context.Context) (string, error) {
	o, err := b.Run.Output(ctx, "busctl", "--system", "--json=short", "--timeout=5", "--",
		"get-property", polkitName, polkitPath, polkitIface, "BackendVersion")
	if err != nil {
		return "", err
	}
	var v struct {
		Type string `json:"type"`
		Data string `json:"data"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(o), &v); err != nil || v.Type != "s" {
		return "", errors.New("polkit's version cannot be read")
	}
	return v.Data, nil
}

// Check calls CheckAuthorization. The call waits as long as ctx allows,
// rounded up to whole seconds, and ends with ctx.
func (b Busctl) Check(ctx context.Context, s Subject, message, cancelID string) (Answer, error) {
	o, err := b.Run.Output(ctx, "busctl", checkArgs(ctx, s, message, cancelID)...)
	if err != nil {
		if strings.Contains(err.Error(), "is not registered") {
			return Answer{}, fmt.Errorf("%w: %v", ErrActionUnknown, err)
		}
		return Answer{}, err
	}
	return parseCheck(o)
}

// checkArgs are busctl's words for one CheckAuthorization: the subject
// (sa{sv}) unix-process with pid, start-time and uid; the action; the
// details a{ss} with the message; the flags; the cancellation id.
func checkArgs(ctx context.Context, s Subject, message, cancelID string) []string {
	timeout := 60
	if dl, ok := ctx.Deadline(); ok {
		timeout = max(1, int((time.Until(dl)+time.Second-1)/time.Second))
	}
	return []string{
		"--system", "--json=short", "--timeout=" + strconv.Itoa(timeout), "--",
		"call", polkitName, polkitPath, polkitIface, "CheckAuthorization",
		"(sa{sv})sa{ss}us",
		"unix-process", "3",
		"pid", "u", strconv.FormatInt(int64(s.PID), 10),
		"start-time", "t", strconv.FormatUint(s.Start, 10),
		"uid", "i", strconv.FormatUint(uint64(s.UID), 10),
		ActionID,
		"1", "polkit.message", message,
		strconv.Itoa(checkFlags),
		cancelID,
	}
}

// parseCheck reads busctl's answer of CheckAuthorization, one struct
// (bba{ss}): {"type":"(bba{ss})","data":[[authorized,challenge,{...}]]}.
// Anything else is an error, never a yes.
func parseCheck(o []byte) (Answer, error) {
	var v struct {
		Type string            `json:"type"`
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(o), &v); err != nil || v.Type != "(bba{ss})" || len(v.Data) != 1 {
		return Answer{}, errors.New("polkit's answer cannot be read")
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(v.Data[0], &parts); err != nil || len(parts) != 3 {
		return Answer{}, errors.New("polkit's answer cannot be read")
	}
	var a Answer
	if json.Unmarshal(parts[0], &a.Authorized) != nil || json.Unmarshal(parts[1], &a.Challenge) != nil {
		return Answer{}, errors.New("polkit's answer cannot be read")
	}
	return a, nil
}

// polkitVersion is the number at the front of a BackendVersion: 126 of
// "126", 0 of "0.105".
func polkitVersion(v string) int {
	i := 0
	for i < len(v) && v[i] >= '0' && v[i] <= '9' {
		i++
	}
	n, err := strconv.Atoi(v[:i])
	if err != nil {
		return 0
	}
	return n
}
