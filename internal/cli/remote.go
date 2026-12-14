package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/out"
)

// Daemon sends one request to zoyyad and returns its answer. An error means
// zoyyad did not answer: no socket, a socket that is not trusted, a refused
// connection or a broken one. An answer that says no is a Response.
type Daemon func(ctx context.Context, req api.Request) (api.Response, error)

// DialError is the error of a Daemon that could not connect. Untrusted says
// the socket, its folder or the server did not pass the trust check.
type DialError struct {
	Err       error
	Untrusted bool
}

func (e *DialError) Error() string { return e.Err.Error() }
func (e *DialError) Unwrap() error { return e.Err }

// How long a request may take. A change that waits for a person's yes gets
// the 60 seconds of the person check and a little more.
const (
	readTimeout   = 15 * time.Second
	changeTimeout = 75 * time.Second
)

const unreachableHint = "start the service with `zoyya service start`, then run it again; `zoyya doctor` says what is wrong"

// unreachable is the error for a daemon that did not answer. Its message
// gives the cause the system reported.
func unreachable(cause error) *out.Error {
	var oe *out.Error
	switch {
	case errors.As(cause, &oe):
		return oe // PLATFORM_UNSUPPORTED and the like keep their own code
	case errors.Is(cause, context.DeadlineExceeded), errors.Is(cause, os.ErrDeadlineExceeded):
		return out.Errf(out.ServiceTimeout, "run it again; if it times out again, run `zoyya doctor`",
			"zoyyad did not answer in time")
	}
	return out.Errf(out.ServiceUnreachable, unreachableHint, "zoyyad does not answer: %s", plain(cause.Error()))
}

// answer is what came back from zoyyad for one request.
type answer struct {
	resp api.Response
	// err is a refusal of zoyyad with its own code, message and hint, or
	// SERVICE_UNREACHABLE and the like when zoyyad did not answer.
	err *out.Error
	// cause is why zoyyad did not answer; nil when it did.
	cause error
}

// reached says zoyyad gave an answer, a refusal included.
func (a answer) reached() bool { return a.cause == nil }

// ask sends one command to zoyyad. args is the object of the request's args,
// nil for none.
func (c call) ask(command string, args any, dryRun bool, timeout time.Duration) answer {
	if c.env.Daemon == nil {
		cause := errors.New("it is not wired to this command line")
		return answer{err: unreachable(cause), cause: cause}
	}
	req := api.Request{API: api.Version, ID: api.NewID(), Command: command, DryRun: dryRun}
	if args != nil {
		b, err := json.Marshal(args)
		if err != nil {
			return answer{err: out.Errf(out.CodeUsage, out.UsageHint, "the arguments cannot be sent")}
		}
		req.Args = b
	}
	flags := c.parseRest().flags
	req.Approve = api.Approve{Yes: flags["yes"] == "true", AllowDangerous: flags["allow-dangerous"] == "true"}
	req.Caller = api.Claim{Agent: c.env.Caller != nil && c.env.Caller().IsAgent()}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	resp, err := c.env.Daemon(ctx, req)
	if err != nil {
		return answer{err: unreachable(err), cause: err}
	}
	if !resp.OK || resp.Error != nil {
		e := resp.Error
		if e == nil {
			return answer{resp: resp, err: out.Errf(out.ServiceDenied, "run `zoyya doctor`", "zoyyad refused the request and gave no reason")}
		}
		return answer{resp: resp, err: &out.Error{Code: e.Code, Message: e.Message, Hint: e.Hint,
			Suggestion: e.Suggestion, Exit: out.ExitFor(out.Code(e.Code))}}
	}
	return answer{resp: resp}
}

// decodeData reads the data of an answer into v.
func decodeData(resp api.Response, v any) *out.Error {
	b, err := json.Marshal(resp.Data)
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	if err != nil {
		return out.Errf(out.ServiceDenied, "run `zoyya doctor`; zoyya and zoyyad may not match",
			"zoyyad gave an answer this zoyya cannot read")
	}
	return nil
}

// parsedRest is the name words and the flags of a command, from what the scan
// left after the command.
type parsedRest struct {
	names []string
	flags map[string]string // a bool flag alone is "true"
}

// parseRest splits what follows the command into names and flags. The scan
// has checked every flag against the command, so a word that starts with a
// dash is one.
func (c call) parseRest() parsedRest {
	p := parsedRest{flags: map[string]string{}}
	for i := 0; i < len(c.rest); i++ {
		a := c.rest[i]
		if a == "--" {
			p.names = append(p.names, c.rest[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			p.names = append(p.names, a)
			continue
		}
		name, val, has := strings.Cut(a, "=")
		var def Flag
		var ok bool
		if long, isLong := strings.CutPrefix(name, "--"); isLong {
			def, ok = flagByName(long)
		} else {
			def, ok = flagByShort(strings.TrimPrefix(name, "-"))
		}
		if !ok {
			continue
		}
		switch {
		case def.Type == "bool" && !has:
			val = "true"
		case !has && i+1 < len(c.rest):
			i++
			val = c.rest[i]
		}
		p.flags[def.Name] = val
	}
	return p
}

// check refuses a command that got fewer than min or more than max name
// words; shape says what it takes.
func (p parsedRest) check(c call, min, max int, shape string) *out.Error {
	if n := len(p.names); n < min || n > max {
		return out.Usage("%s takes %s", c.leaf.Command(), shape).
			WithHint("run `" + helpLine(c.leaf.Path) + "` to see how to use it")
	}
	return nil
}

// plain makes a text from outside safe to print at a terminal: a control
// character, a line break included, becomes a question mark.
func plain(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' {
			return '?'
		}
		return r
	}, s)
}
