package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"

	"github.com/sgnd/zoyya/internal/cli"
	"github.com/sgnd/zoyya/internal/daemon/api"
	"github.com/sgnd/zoyya/internal/daemon/transport"
)

// socket reaches zoyyad on its local socket. Each request makes its own
// connection. Before it sends anything the transport checks that the socket,
// its folder and the process at the other end belong to serverUID, which is
// root: a socket another account made is not trusted.
type socket struct {
	path      string
	serverUID uint32
	// show prints a prompt of the person check that zoyyad sends; nil: a
	// prompt is an error.
	show func(api.Prompt) error
}

func (s socket) do(ctx context.Context, req api.Request) (api.Response, error) {
	conn, err := transport.Dial(ctx, s.path, transport.DialConfig{ServerUID: s.serverUID})
	if err != nil {
		return api.Response{}, &cli.DialError{Err: err, Untrusted: errors.Is(err, transport.ErrUntrusted)}
	}
	defer conn.Close()
	return api.Exchange(ctx, conn, req, s.show)
}

// showPrompt prints the typed answer of the person check to w, the
// terminal: zoyyad reads the code from the terminal itself, never from this
// program.
func showPrompt(w io.Writer) func(api.Prompt) error {
	return func(p api.Prompt) error {
		_, err := fmt.Fprintf(w, "zoyyad asks a person to confirm: %s\nType this code on this terminal and press Enter: %s\n",
			plainText(p.Text), plainText(p.Code))
		return err
	}
}

// plainText makes a text safe to print at a terminal: a control character
// becomes a question mark.
func plainText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return '?'
		}
		return r
	}, s)
}
