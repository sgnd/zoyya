package store

import (
	"context"
	"sync"
)

// socketMax bounds the sockets the log remembers the rows of. A socket is
// named by Silent within about a minute of its connect, so this holds the
// UDP connects of many minutes; past it the socket put first is forgotten
// first, and its row is never marked.
const socketMax = 8192

// socketRowsMax bounds the rows one socket links to: glibc connects one
// socket to each address it sorts, a few per name.
const socketRowsMax = 8

// socketRows links each UDP socket of a connection row to that row, until
// Silent names the socket or it is forgotten. It is kept in memory only: a
// restart forgets every link, and no row is marked for a socket from before.
type socketRows struct {
	mu    sync.Mutex
	of    map[uint64][]int64
	order []uint64 // the sockets in the order they were first put, a ring once full
	next  int      // the place in order to reuse next, once full
}

// put links socket to the row id.
func (l *socketRows) put(socket uint64, id int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.of == nil {
		l.of = make(map[uint64][]int64)
	}
	rows, ok := l.of[socket]
	if !ok {
		if len(l.order) < socketMax {
			l.order = append(l.order, socket)
		} else {
			delete(l.of, l.order[l.next])
			l.order[l.next] = socket
			l.next = (l.next + 1) % socketMax
		}
	}
	if len(rows) < socketRowsMax {
		l.of[socket] = append(rows, id)
	}
}

// take returns the rows of each socket and forgets them, so a socket
// counts once. Its place in the ring stays until reused.
func (l *socketRows) take(sockets []uint64) []int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	var ids []int64
	for _, s := range sockets {
		ids = append(ids, l.of[s]...)
		delete(l.of, s)
	}
	return ids
}

// Silent counts, on the row of each socket's UDP connect, one connect that
// closed with nothing sent. The sensor names a socket here only when the
// byte counts prove it sent nothing; a socket the log does not link to a
// row (written before this run, forgotten, or its row not written yet) is
// skipped. A row is an address check once each of its repeats counts so.
func (s *Store) Silent(ctx context.Context, sockets []uint64) error {
	if s.isClosed() {
		return ErrClosed
	}
	ids := s.sockets.take(sockets)
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	for _, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE connections SET silent_count = silent_count + 1
			WHERE id = ? AND silent_count < repeat_count`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}
