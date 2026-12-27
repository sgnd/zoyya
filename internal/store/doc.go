// Package store is the SQLite log of zoyyad: the connections it saw, the
// waiting questions, and the audit, a hash chain with a row for every
// change.
//
// # Files
//
// The database is zoyya.db in the state folder, with its -wal and -shm
// files (and a -journal before WAL mode is on). Every folder above the
// state folder follows the rule of internal/trust, as the socket and the
// config store do. The state folder belongs to root (or Options.Owner) and
// gives group and others no access; each file is a regular file of root,
// mode 0600. The folder and the database are made through an open folder,
// with their modes set through a descriptor, and only when this code made
// them; a folder or file found with another mode is refused and left as it
// is. A link in place of any of them is refused. A file or folder that
// fails is not opened: the log stays shut, and the daemon refuses changes
// instead of making them unrecorded. SQLite keeps its temporary data in
// memory (temp_store), so it makes no file outside the state folder.
//
// The driver is modernc.org/sqlite: pure Go, no cgo. Every connection runs
// in defensive mode, with secure delete, no trusted schema, foreign keys on
// and a busy timeout of 2 seconds. One connection writes, in WAL mode with
// synchronous FULL, so a row is on disk when its commit returns; a few
// read-only ones serve lists and checks.
//
// # The audit chain
//
// Each audit row holds the hash of the row before it, and its own hash is
// SHA-256 of that previous hash and the row's canonical content, its number
// included. The last number and hash are kept in the meta table in the same
// transaction as the row. Check walks the chain and names the first row that
// does not check: a row changed, removed or moved, a row put in the middle,
// a row added at the end without the head in meta, a cut tail, a value its
// field cannot hold, and rows removed from the start that the newest prune
// row does not name. Open runs the same check on the whole chain and stays
// shut when it fails; `audit list` names such a row as well.
//
// The chain has no key. It finds a careless edit and a damaged disk. It does
// not stand against an account that may write the database, which the modes
// of the folder and the files keep to root: such an account can compute the
// hashes as the store does. What keeps other accounts out is those modes,
// not the chain. An Anchor gets the head after every write, to keep it
// outside the database; nothing is wired to it yet.
//
// What the chain alone cannot see, until an anchor outside the file is
// wired: a row added at the end with a correct hash and the head in meta
// moved to it; a tail cut off with the head moved back; a whole new chain;
// a database deleted whole, which starts a fresh chain; a rollback of the
// files to an older copy, which checks as a shorter chain; and a database
// deleted together with the config store's last good copies, which makes a
// later start look like the first (the "ran before" sign is gone).
//
// A change is recorded before it is applied: Audit writes the row and
// returns its number, Commit or Abort marks the outcome in a second row. A
// change whose row cannot be written is refused (Change does all three). A
// change whose apply panics gets the outcome "interrupted" at once; one a
// crash left pending gets it at the next start, in a row of the daemon.
//
// # What goes in
//
// Text from outside (program paths, hosts, arguments) is stored only as a
// bound parameter. Control characters, line breaks, invalid UTF-8 and the
// characters that reorder text are escaped, and each field is cut to its
// limit, so a stored value is safe to print. Secret arguments keep their
// name and the first 8 hex digits of their SHA-256, never the value.
//
// # Limits
//
// Connection rows go through a bounded queue. When it is full a row is
// dropped and counted, never waited on: the decision path does not stall on
// the disk. Audit rows never go through that queue and are never dropped: a
// caller waits for its row or gets an error. Close waits 10 seconds in all
// for the queue to reach the disk; after that it drops and counts the rows
// still queued and says so, and zoyyad exits with LOG_FAILED.
//
// Prune deletes connections and questions older than the retention, and
// over the size cap the oldest connections first. The audit is kept at least
// one year whatever the retention, up to AuditMaxRows rows, and is pruned
// from the oldest end only. Past AuditMaxRows a prune removes the oldest
// rows down to nine tenths of it, also when the clock looks wrong, with a
// prune row that says reason "size", but never past a change row inside the
// year: only read rows and older changes go for size. When that leaves the
// audit over its limit, AuditFull says so, and ReadHeavy names the accounts
// past a twentieth of the limit in read rows: zoyyad writes their reads as
// one summary row a day.
// The bytes cap never removes audit rows. The year is measured back from the time of the newest row
// that is not a prune row, so a prune made while the clock is ahead does not
// make the next prune remove the last year. A change recorded while the
// clock is ahead does move the year, so a prune always keeps the newest
// AuditKeepRows rows whatever their time. When the clock looks wrong (a
// connection or audit row stamped more than ClockSlack ahead of it, or the
// clock moved ClockSlack further than the monotonic time since Open), Prune
// removes nothing by time, only for size, and says so with ErrClockWrong. With
// the clock behind that row, or with a row stamped later than the rows after
// it, the audit is not pruned and Prune says why. A prune first appends a
// row of the daemon, command "audit prune", that names the rows it removes
// and the hash of the last one; only the prune writes that row. That number
// and hash also stay in meta, where Check starts, and Check refuses a start
// the newest prune row does not name.
//
// # Schema
//
// The version is PRAGMA user_version. Migrations run forward only, one
// transaction each, after a copy of the database is made beside it
// (zoyya.db-v<old>, made empty with mode 0600, then filled). A copy already
// there stops the migration. Each Open, once the database is at this
// version and its files and audit chain check, removes every copy whose old
// version is below it; a migration or check that fails leaves the copy as
// the way back. A copy that cannot be removed does not stop Open:
// OldCopyError says why, and the next Open tries again. A copy of this
// version or a newer one, as a downgrade leaves, stays; KeptCopies names it. A database newer
// than this code is not opened.
package store
