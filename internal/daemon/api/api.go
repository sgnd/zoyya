// Package api is the wire format of the local socket between zoyya and
// zoyyad: one JSON request on one line, answered by one line that is the
// envelope of internal/out plus the request's id. One connection carries one
// request.
//
// Everything in a request is written by the caller, so nothing in it says
// who the caller is. The daemon reads identity from the kernel; a request can
// only add the agent mark, never take it away or claim a person.
//
// The package has no platform code: the command line and the daemon share it
// on every system.
package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
	"unicode/utf8"

	"github.com/sgnd/zoyya/internal/out"
)

// Version is the socket API this build speaks. It is not the output
// contract (meta.contract). Inside one version commands and fields are only
// added; a break raises it, and there is no fallback to an older one.
const Version = 1

// Limits of one request and one answer.
const (
	MaxRequestBytes  = 1 << 20  // one request line, without the newline
	MaxResponseBytes = 16 << 20 // one answer line, read by the client
	MaxDepth         = 32       // nesting of objects and arrays in a request
	maxCommandBytes  = 128
)

// Request is one call to the daemon.
type Request struct {
	API     int    `json:"api"`
	ID      string `json:"id"`      // 128 random bits, lower-case hex
	Command string `json:"command"` // the command's words, as tier.Key.Command writes them
	// Args are the values of the command's name and flags. The daemon parses
	// them again; the client's parse is a convenience.
	Args    json.RawMessage `json:"args,omitempty"`
	DryRun  bool            `json:"dry_run,omitempty"`
	Approve Approve         `json:"approve"`
	Caller  Claim           `json:"caller"`
}

// Approve holds the approval flags the caller typed. No field carries a
// person's presence: that comes from the operating system, never a message.
type Approve struct {
	Yes            bool `json:"yes"`
	AllowDangerous bool `json:"allow_dangerous"`
}

// Claim is what a caller may say about itself. Agent true makes the daemon
// treat it as an agent; false changes nothing. There is no field for "I am a
// person" or "I am an admin".
type Claim struct {
	Agent bool `json:"agent"`
}

// Response is the answer to one request: the envelope every zoyya command
// prints, plus the request's id (empty when the request could not be read).
type Response struct {
	ID string `json:"id"`
	out.Envelope
}

// NewID returns a fresh request id: 128 bits from the system's secure
// random source, in lower-case hex.
func NewID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never returns an error
	return hex.EncodeToString(b[:])
}

// ReadRequest reads one request line from r and checks it. A request that
// breaks the format gives an *out.Error with a usage code; a failure to read
// (a deadline, a closed connection) gives the reader's error.
func ReadRequest(r io.Reader) (Request, error) {
	b, err := readLine(r, MaxRequestBytes)
	switch {
	case errors.Is(err, errTooLarge):
		return Request{}, out.Usage("the request is larger than %d bytes", MaxRequestBytes)
	case err != nil:
		return Request{}, err
	case len(b) == 0:
		return Request{}, out.Usage("no request was sent")
	}
	return parseRequest(b)
}

func parseRequest(b []byte) (Request, error) {
	if !utf8.Valid(b) {
		return Request{}, out.Usage("the request is not valid UTF-8")
	}
	if !depthWithin(b, MaxDepth) {
		return Request{}, out.Usage("the request is nested deeper than %d levels", MaxDepth)
	}
	if err := checkKeys(b); err != nil {
		return Request{}, out.Usage("the request is not a request of socket API %d: %v", Version, err)
	}
	var req Request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return Request{}, out.Usage("the request is not a request of socket API %d: %v", Version, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Request{}, out.Usage("the request line holds more than one JSON value")
	}
	switch {
	case req.API != Version:
		return Request{}, out.Errf(out.CodeUsage, "zoyya and zoyyad do not match: install the same version of both; `zoyya version` shows the version of zoyya",
			"socket API %d is not spoken here; this zoyyad speaks %d", req.API, Version)
	case !validID(req.ID):
		return Request{}, out.Usage("the request id must be 32 lower-case hex digits")
	case !validCommand(req.Command):
		return Request{}, out.Usage("the command must be one to three lower-case words, one space apart")
	}
	if a := bytes.TrimSpace(req.Args); len(a) > 0 {
		if bytes.Equal(a, []byte("null")) {
			req.Args = nil
		} else if a[0] != '{' {
			return Request{}, out.Usage("args must be a JSON object")
		}
	}
	return req, nil
}

// fields are the keys an object of the request may hold, each with the keys
// of its own value. A nil fields takes any key: the keys of args belong to
// the command.
type fields map[string]fields

var requestFields = fields{
	"api": nil, "id": nil, "command": nil, "args": nil, "dry_run": nil,
	"approve": {"yes": nil, "allow_dangerous": nil},
	"caller":  {"agent": nil},
}

// checkKeys refuses what encoding/json lets through: a field name in another
// case ("API", "Agent") and a key that comes twice in one object, where the
// last one would win. Duplicates are refused at every depth, args included.
func checkKeys(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return walkKeys(dec, requestFields)
}

// walkKeys reads one value. f is non-nil when the value, if an object, may
// hold only the keys f names, written exactly so.
func walkKeys(dec *json.Decoder, f fields) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch tok {
	case json.Delim('['):
		for dec.More() {
			if err := walkKeys(dec, nil); err != nil {
				return err
			}
		}
	case json.Delim('{'):
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return err
			}
			k, _ := kt.(string)
			if seen[k] {
				return errors.New("a key comes twice in one object")
			}
			seen[k] = true
			sub, known := f[k]
			if f != nil && !known {
				return errors.New("a key is not a field of the request (keys are case-sensitive)")
			}
			if err := walkKeys(dec, sub); err != nil {
				return err
			}
		}
	default:
		return nil
	}
	_, err = dec.Token() // the closing bracket
	return err
}

// WriteResponse writes resp as one JSON line. The contract number is set
// here, so no caller can forget it.
func WriteResponse(w io.Writer, resp Response) error {
	resp.Meta.Contract = out.Contract
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(resp)
}

// Exchange sends req on conn and reads the answer. ctx bounds the whole
// exchange. An answer for another id is an error.
func Exchange(ctx context.Context, conn net.Conn, req Request) (Response, error) {
	b, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("encoding the request: %w", err)
	}
	if len(b) > MaxRequestBytes {
		return Response{}, out.Usage("the request is larger than %d bytes", MaxRequestBytes)
	}
	if dl, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(dl); err != nil {
			return Response{}, err
		}
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	// The daemon may answer and close before it reads the request (a
	// connection over its limits). The write then fails, but the answer is
	// there to read, so a failed write is reported only when no answer is.
	_, werr := conn.Write(append(b, '\n'))
	line, err := readLine(conn, MaxResponseBytes)
	if err == nil && len(line) == 0 && werr != nil {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		if werr != nil {
			return Response{}, fmt.Errorf("sending the request: %w", werr)
		}
		return Response{}, fmt.Errorf("reading the answer: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("reading the answer: %w", err)
	}
	// A request the daemon could not read is answered with no id.
	if resp.ID != req.ID && (resp.ID != "" || resp.OK) {
		return Response{}, errors.New("the answer is for another request")
	}
	return resp, nil
}

var errTooLarge = errors.New("line too large")

// readLine reads up to the first newline, which it drops. At most max bytes
// before the newline are read; a line without a newline at the end of the
// input counts as a line.
func readLine(r io.Reader, max int) ([]byte, error) {
	br := bufio.NewReader(io.LimitReader(r, int64(max)+1))
	var b []byte
	for {
		chunk, err := br.ReadSlice('\n')
		b = append(b, chunk...)
		switch {
		case err == nil:
			return b[:len(b)-1], nil
		case errors.Is(err, bufio.ErrBufferFull):
			if len(b) > max {
				return nil, errTooLarge
			}
		case errors.Is(err, io.EOF):
			if len(b) > max {
				return nil, errTooLarge
			}
			return b, nil
		default:
			return nil, err
		}
	}
}

// depthWithin reports whether the JSON text b nests objects and arrays at
// most max deep. Brackets inside strings do not count.
func depthWithin(b []byte, max int) bool {
	depth, inString, escaped := 0, false, false
	for _, c := range b {
		if inString {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > max {
				return false
			}
		case '}', ']':
			depth--
		}
	}
	return true
}

func validID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validCommand: one to three words of lower-case letters, digits and dashes,
// each starting with a letter, one space apart.
func validCommand(s string) bool {
	if len(s) == 0 || len(s) > maxCommandBytes {
		return false
	}
	words, start := 1, true
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == ' ':
			if start {
				return false
			}
			words, start = words+1, true
		case c >= 'a' && c <= 'z':
			start = false
		case (c >= '0' && c <= '9') || c == '-':
			if start {
				return false
			}
		default:
			return false
		}
	}
	return !start && words <= 3
}
