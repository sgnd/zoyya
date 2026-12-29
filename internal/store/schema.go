package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ErrSchemaNewer is the refusal to open a database that a newer zoyyad
// wrote: its layout is not known here, so nothing is written to it.
var ErrSchemaNewer = errors.New("the database is newer than this zoyyad")

// migration brings the database to version from version-1.
type migration struct {
	version int
	sql     string
}

// migrations are the steps in order, forward only. A step stays until every
// install has run it.
var migrations = []migration{{1, schemaV1}, {2, schemaV2}, {3, schemaV3}, {4, schemaV4}}

// schemaV1 is the first layout. Times are UTC text, 2026-12-14T10:00:00Z.
const schemaV1 = `
CREATE TABLE meta (
	key   TEXT PRIMARY KEY,
	value TEXT NOT NULL
) STRICT;

CREATE TABLE programs (
	id            INTEGER PRIMARY KEY,
	path          TEXT NOT NULL,
	ident         TEXT NOT NULL DEFAULT '',
	sha256        TEXT NOT NULL DEFAULT '',
	signer        TEXT NOT NULL DEFAULT '',
	signed        INTEGER NOT NULL DEFAULT 0,
	first_seen_at TEXT NOT NULL,
	UNIQUE (path, ident, sha256)
) STRICT;

CREATE TABLE connections (
	id             INTEGER PRIMARY KEY,
	seen_at        TEXT NOT NULL,
	last_seen_at   TEXT NOT NULL,
	repeat_count   INTEGER NOT NULL DEFAULT 1,
	account        TEXT NOT NULL,
	program_id     INTEGER NOT NULL REFERENCES programs (id),
	via_program_id INTEGER REFERENCES programs (id),
	parents        TEXT NOT NULL DEFAULT '[]',
	direction      TEXT NOT NULL CHECK (direction IN ('out', 'in')),
	host           TEXT NOT NULL DEFAULT '',
	host_source    TEXT NOT NULL CHECK (host_source IN ('dns', 'flow', 'unknown')),
	ip             TEXT NOT NULL DEFAULT '',
	port           INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
	protocol       TEXT NOT NULL DEFAULT '',
	verdict        TEXT NOT NULL CHECK (verdict IN ('allow', 'deny', 'ask', 'held')),
	decided_by     TEXT NOT NULL CHECK (decided_by IN ('rule', 'mode', 'list', 'fail')),
	rule_origin    TEXT NOT NULL DEFAULT '',
	rule_number    INTEGER,
	mode           TEXT NOT NULL DEFAULT '',
	country        TEXT NOT NULL DEFAULT '',
	city           TEXT NOT NULL DEFAULT '',
	hidden         INTEGER NOT NULL DEFAULT 0
) STRICT;
CREATE INDEX connections_seen ON connections (seen_at);
CREATE INDEX connections_account_seen ON connections (account, seen_at);
CREATE INDEX connections_program_seen ON connections (program_id, seen_at);

CREATE TABLE traffic (
	bucket_at  TEXT NOT NULL,
	bucket     TEXT NOT NULL CHECK (bucket IN ('minute', 'hour', 'day')),
	program_id INTEGER NOT NULL REFERENCES programs (id),
	up_bytes   INTEGER NOT NULL DEFAULT 0,
	down_bytes INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (bucket, bucket_at, program_id)
) STRICT;

CREATE TABLE requests (
	id                  INTEGER PRIMARY KEY,
	short_number        INTEGER NOT NULL,
	created_at          TEXT NOT NULL,
	program_id          INTEGER NOT NULL REFERENCES programs (id),
	first_connection_id INTEGER,
	attempt_count       INTEGER NOT NULL DEFAULT 1,
	last_attempt_at     TEXT NOT NULL,
	state               TEXT NOT NULL CHECK (state IN ('waiting', 'allowed', 'denied', 'expired')),
	answered_at         TEXT,
	answered_by         TEXT,
	rule_number         INTEGER
) STRICT;
CREATE INDEX requests_created ON requests (created_at);

CREATE TABLE audit (
	seq          INTEGER PRIMARY KEY,
	at           TEXT NOT NULL,
	ref          INTEGER,
	who          TEXT NOT NULL CHECK (who IN ('person', 'agent', 'management', 'break-glass', 'daemon', 'file')),
	account      TEXT NOT NULL DEFAULT '',
	pid          INTEGER NOT NULL DEFAULT 0,
	program      TEXT NOT NULL DEFAULT '',
	agent_name   TEXT NOT NULL DEFAULT '',
	command      TEXT NOT NULL,
	args         TEXT NOT NULL DEFAULT '{}',
	dry_run      INTEGER NOT NULL DEFAULT 0,
	outcome      TEXT NOT NULL,
	state_before TEXT NOT NULL DEFAULT '',
	state_after  TEXT NOT NULL DEFAULT '',
	prev         TEXT NOT NULL,
	hash         TEXT NOT NULL
) STRICT;
CREATE UNIQUE INDEX audit_ref ON audit (ref) WHERE ref IS NOT NULL;
CREATE INDEX audit_at ON audit (at);
CREATE TRIGGER audit_rows_stay BEFORE UPDATE ON audit
BEGIN
	SELECT RAISE(ABORT, 'audit rows are never changed');
END;
`

// schemaV2 lets a connection's host source be unconfirmed: a name from a
// DNS answer that zoyyad has not confirmed with its own lookup. SQLite
// cannot change a CHECK in place, so the table is made again with the rows
// copied over.
const schemaV2 = `
CREATE TABLE connections_v2 (
	id             INTEGER PRIMARY KEY,
	seen_at        TEXT NOT NULL,
	last_seen_at   TEXT NOT NULL,
	repeat_count   INTEGER NOT NULL DEFAULT 1,
	account        TEXT NOT NULL,
	program_id     INTEGER NOT NULL REFERENCES programs (id),
	via_program_id INTEGER REFERENCES programs (id),
	parents        TEXT NOT NULL DEFAULT '[]',
	direction      TEXT NOT NULL CHECK (direction IN ('out', 'in')),
	host           TEXT NOT NULL DEFAULT '',
	host_source    TEXT NOT NULL CHECK (host_source IN ('dns', 'unconfirmed', 'flow', 'unknown')),
	ip             TEXT NOT NULL DEFAULT '',
	port           INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
	protocol       TEXT NOT NULL DEFAULT '',
	verdict        TEXT NOT NULL CHECK (verdict IN ('allow', 'deny', 'ask', 'held')),
	decided_by     TEXT NOT NULL CHECK (decided_by IN ('rule', 'mode', 'list', 'fail')),
	rule_origin    TEXT NOT NULL DEFAULT '',
	rule_number    INTEGER,
	mode           TEXT NOT NULL DEFAULT '',
	country        TEXT NOT NULL DEFAULT '',
	city           TEXT NOT NULL DEFAULT '',
	hidden         INTEGER NOT NULL DEFAULT 0
) STRICT;
INSERT INTO connections_v2 SELECT * FROM connections;
DROP TABLE connections;
ALTER TABLE connections_v2 RENAME TO connections;
CREATE INDEX connections_seen ON connections (seen_at);
CREATE INDEX connections_account_seen ON connections (account, seen_at);
CREATE INDEX connections_program_seen ON connections (program_id, seen_at);
`

// schemaV3 gives each traffic row the account of its sockets, inside the
// key, so the bytes of two accounts never add into one row and a reader of
// one account reads only its own. The key changes, so the table is made
// again with the rows copied over. A row from before has an empty account:
// only a reader of every account sees it.
const schemaV3 = `
CREATE TABLE traffic_v3 (
	bucket_at  TEXT NOT NULL,
	bucket     TEXT NOT NULL CHECK (bucket IN ('minute', 'hour', 'day')),
	account    TEXT NOT NULL DEFAULT '',
	program_id INTEGER NOT NULL REFERENCES programs (id),
	up_bytes   INTEGER NOT NULL DEFAULT 0,
	down_bytes INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (bucket, bucket_at, account, program_id)
) STRICT;
INSERT INTO traffic_v3 (bucket_at, bucket, program_id, up_bytes, down_bytes)
	SELECT bucket_at, bucket, program_id, up_bytes, down_bytes FROM traffic;
DROP TABLE traffic;
ALTER TABLE traffic_v3 RENAME TO traffic;
CREATE INDEX traffic_account_bucket ON traffic (account, bucket, bucket_at);
`

// schemaV4 counts, on each connection row, the UDP connects of the row
// whose socket closed with nothing sent (Store.Silent). A row whose every
// repeat is such a connect is an address check: glibc connects a UDP socket
// to each address of a name to sort them, and sends nothing. The column is
// added in place; a row from before counts none.
const schemaV4 = `
ALTER TABLE connections ADD COLUMN silent_count INTEGER NOT NULL DEFAULT 0;
`

// checkMigrations refuses a list that is not 1, 2, 3 ... in order.
func checkMigrations(ms []migration) error {
	if len(ms) == 0 {
		return errors.New("no schema")
	}
	for i, m := range ms {
		if m.version != i+1 {
			return fmt.Errorf("migration %d has version %d", i, m.version)
		}
	}
	return nil
}

// migrate brings the database to the last version of ms. Before a step on
// a database that holds data, it copies the database to zoyya.db-v<old> in
// root, the state folder: the copy is made empty with mode 0600 first, then
// filled, so it never has another mode. A copy already there stops the
// migration and is left as it is.
func migrate(ctx context.Context, db *sql.DB, root *os.Root, ms []migration) error {
	if err := checkMigrations(ms); err != nil {
		return err
	}
	var v int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	last := ms[len(ms)-1].version
	switch {
	case v > last:
		return fmt.Errorf("%w: it has version %d, this zoyyad knows %d", ErrSchemaNewer, v, last)
	case v == last:
		return nil
	case v > 0:
		name := fmt.Sprintf("%s-v%d", FileName, v)
		if err := makeFile(root, name); err != nil {
			return fmt.Errorf("the copy of the database before the migration: %w", err)
		}
		// VACUUM INTO fills an empty file and keeps its mode.
		if _, err := db.ExecContext(ctx, "VACUUM INTO ?", filepath.Join(root.Name(), name)); err != nil {
			return fmt.Errorf("copying the database before the migration: %w", err)
		}
	}
	for _, m := range ms[v:] {
		if err := step(ctx, db, m); err != nil {
			return fmt.Errorf("migration to version %d: %w", m.version, err)
		}
	}
	return nil
}

func step(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // after Commit it does nothing
	if _, err := tx.ExecContext(ctx, m.sql); err != nil {
		return err
	}
	// PRAGMA takes no bound value; the version is an int from the list.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", m.version)); err != nil {
		return err
	}
	return tx.Commit()
}

// removeOldCopies removes every copy of the database from before a
// migration (zoyya.db-v<old>) in root whose old version is below version,
// the version the database has now. It is called only once the database is
// at that version and checks. Each name that does not go is in the error.
// It returns the copies it keeps on purpose: those of this version or a
// newer one, as a downgrade leaves them.
func removeOldCopies(root *os.Root, version int) (kept []string, _ error) {
	d, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("the copies of the database from before a migration: %w", err)
	}
	names, err := d.Readdirnames(-1)
	_ = d.Close()
	if err != nil {
		return nil, fmt.Errorf("the copies of the database from before a migration: %w", err)
	}
	var errs []error
	for _, name := range names {
		old, ok := strings.CutPrefix(name, FileName+"-v")
		if !ok {
			continue
		}
		v, err := strconv.Atoi(old)
		if err != nil || v < 1 || strconv.Itoa(v) != old {
			continue
		}
		if v >= version {
			kept = append(kept, name)
			continue
		}
		if err := root.Remove(name); err != nil {
			errs = append(errs, fmt.Errorf("removing the copy of the database from before a migration: %w", err))
		}
	}
	return kept, errors.Join(errs...)
}
