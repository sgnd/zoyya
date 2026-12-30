// Package out renders every command result as one stable JSON envelope.
// The field names, the contract number and the exit codes follow komando's,
// so an agent that knows one reads the other.
package out

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
)

// Exit codes are part of the public contract. Agents may branch on them.
// Each number keeps the meaning it has in komando.
const (
	ExitOK          = 0
	ExitError       = 1 // a local failure
	ExitUsage       = 2 // usage, invalid, unsupported
	ExitNotFound    = 3 // not found, missing
	ExitUnreachable = 4 // auth, unreachable, tls
	ExitDenied      = 5 // denied, failed
	ExitApproval    = 6 // an approval is needed: a person's yes at the person check, or admin rights
	ExitTimeout     = 7
	ExitConflict    = 8
)

// Contract is the version of the output contract: the envelope, field
// names, error codes and exit codes. Within one contract fields and codes
// are only added, never renamed or removed; a breaking change raises it.
const Contract = 1

// UsageHint is the hint of a usage error that gives none of its own.
const UsageHint = "run `zoyya --help` to see the commands"

// Error is a typed error with a stable code, an exit code and a hint that
// says how to recover.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
	// Suggestion is the one command line that is the closest to what was
	// typed. It is also in the hint, because agents are taught to read the hint.
	Suggestion string `json:"suggestion,omitempty"`
	Exit       int    `json:"-"`
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// WithHint sets the hint.
func (e *Error) WithHint(h string) *Error { e.Hint = h; return e }

// WithSuggestion sets the suggestion.
func (e *Error) WithSuggestion(s string) *Error { e.Suggestion = s; return e }

// MarshalJSON writes the error with a hint even when its code gave none:
// error.hint always says what to try next.
func (e Error) MarshalJSON() ([]byte, error) {
	type plain Error
	p := plain(e)
	if p.Hint == "" {
		p.Hint = DefaultHint(e.Exit)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false) // the outer encoder decides, as for any field
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// DefaultHint is the next step for an error whose code gives no hint, by
// its exit code.
func DefaultHint(exit int) string {
	switch exit {
	case ExitUsage:
		return UsageHint
	case ExitNotFound:
		return "check the name in the matching list command, then run it again"
	case ExitUnreachable:
		return "install the service with `sudo zoyya service install`, or start it with `sudo zoyya service start`, then run it again"
	case ExitDenied:
		return "read the log with `zoyya service read`, then run it again"
	case ExitApproval:
		return "stop and tell the person what you want to do and why; do not add an approval flag yourself"
	case ExitTimeout:
		return "run it again; if it times out again, look at `zoyya status`"
	case ExitConflict:
		return "the state is not what the command expected: look at it again with the matching list command, then run it again"
	}
	return "read the message and run it again"
}

// Errf makes an Error with a formatted message. The exit code is the one of
// the code's row in the catalog.
func Errf(code Code, hint, format string, a ...any) *Error {
	return &Error{Code: string(code), Message: fmt.Sprintf(format, a...), Hint: hint, Exit: ExitFor(code)}
}

// Usage makes a usage error.
func Usage(format string, a ...any) *Error {
	return Errf(CodeUsage, UsageHint, format, a...)
}

// Envelope is the single JSON object printed on stdout for every command.
type Envelope struct {
	OK      bool   `json:"ok"`
	Command string `json:"command"`
	Data    any    `json:"data,omitempty"`
	Error   *Error `json:"error,omitempty"`
	Meta    Meta   `json:"meta"`
}

// Meta is information about the run, not about its result.
type Meta struct {
	Contract   int    `json:"contract"`
	Version    string `json:"version"`
	DurationMS int64  `json:"duration_ms"`
	// Warnings are things that went wrong beside the result.
	Warnings []string `json:"warnings,omitempty"`
	// Truncated: a list stopped at --limit; more items exist.
	Truncated bool `json:"truncated,omitempty"`
	// WouldNeed: on a --dry-run, every approval the real run needs.
	WouldNeed []string `json:"would_need,omitempty"`
}

// Write prints env as one JSON object and a newline. The contract number is
// always set here, so no caller can forget it.
func Write(w io.Writer, env Envelope, pretty bool) error {
	env.Meta.Contract = Contract
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if pretty {
		enc.SetIndent("", "  ")
	}
	return enc.Encode(env)
}
