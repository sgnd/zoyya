package main

import (
	"context"
	"errors"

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
}

func (s socket) do(ctx context.Context, req api.Request) (api.Response, error) {
	conn, err := transport.Dial(ctx, s.path, transport.DialConfig{ServerUID: s.serverUID})
	if err != nil {
		return api.Response{}, &cli.DialError{Err: err, Untrusted: errors.Is(err, transport.ErrUntrusted)}
	}
	defer conn.Close()
	return api.Exchange(ctx, conn, req)
}
