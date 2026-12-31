// Package config is the config store of zoyyad: rules.toml and config.toml in
// the config folder, the last good copy of each in the state folder, and the
// snapshot the daemon enforces.
//
// # Trust
//
// A file is read only when nothing in its path is a symbolic link, when the
// file and the folders from the config or state folder down are owned by root
// (or by Options.Owner) and cannot be written by group or others, and when
// every folder above passes the rule of internal/trust, the one the socket of
// zoyyad follows: owned by root or Options.Owner, writable by others only
// when sticky (as /tmp is), and by its group only when sticky or when root
// owns it and the group is a system group. The links of the system above the
// config folder (/etc to /private/etc on macOS) are resolved once, when the
// store is made. The file is opened through os.Root, never followed, and
// checked on the open handle. A file larger than its limit, not UTF-8, over a
// limit of the rule engine's guard (rules.CheckShape), or of a newer format
// is not read.
//
// # Writing
//
// The daemon is the only writer. A write goes to a new file with a random name
// in the same folder, is flushed, renamed over the old file, and the folder is
// flushed. A failure at any step leaves the old file or the new one, never part
// of one. A crash can also leave the new file under its temporary name, which
// nothing reads: New removes it when it passes the trust check of a config
// file, and Leftovers names what is there for `zoyya doctor`. A link, a
// folder or a file of another account under such a name is never touched.
//
// The store makes the config folder (0755), the state folder and its
// last-good folder (0700) when they are missing, and sets the mode through
// an open handle only on a folder it made, which must be empty. A folder
// that is there keeps its mode: one with more bits than that mode is refused
// and left as it is, as the log refuses its state folder.
//
// # Reload and hand edits
//
// Reload reads a file again when its size, time or identity changed and its
// content hash differs. A new snapshot, with the next generation number, is
// swapped in whole: a reader sees one generation or the next, never a mix.
//
// A file the daemon did not write is a hand edit. An invalid one changes
// nothing: the daemon keeps the set it has, or at start the last good copy,
// and the snapshot names the fault. A valid one is split: the parts known to
// tighten apply at once, every other part is held until a person runs
// `zoyya import`, so a program that can write the file cannot loosen the rules
// past the person check. At start the file is judged against the last good
// copy. A copy that is there and cannot be used leaves the earlier state
// unknown, so the base is the strictest one: silent-deny, no allow rule, every
// allow-*, agent-read and show-other-users switch off. Only a first start,
// with no copy at all, applies the file whole. A file state with held parts
// names the command that applies them: PlanHeld plans the file whole, and
// ApplyChange writes it once a person confirmed the plan.
//
// A hand edit to block-all waits RollbackAfter for ConfirmMode; without it
// the mode before comes back. A write that keeps block-all does not end the
// wait; only one that sets another mode does. While it waits, the last good
// copy holds the mode before, so a crash starts the wait again.
//
// # Audit
//
// A change of what is in force that no command makes gets its audit row
// before it takes effect, through Options.Record, which New requires: a hand
// edit (by the file) taken at start, at a look or on SIGHUP, the block-all
// rollback and a new managed policy (both by the daemon). Nothing in force
// changed, no row. When the row is not written, a change that tightens is in
// force anyway, and the file state says "in force without its audit row".
// One that loosens is not in force, and the state says why: the rollback and
// a managed policy are tried again at the next look; of a hand edit, the
// parts that tighten are in force and the rest are held for `zoyya import`.
// The last good copies are written after the row, so a change held for its
// row never reaches them.
//
// # Managed tier
//
// A ManagedSource gives the managed rules and the settings it locks. Nothing
// implements it until the managed tier is built. It is asked without the
// store's lock and within ManagedTimeout, so a slow pull holds up no write.
// Managed rules are never written here, and a locked setting cannot be
// changed by a local write.
//
// # Format
//
// A file of format 1 has no format key. A file that names a newer format is
// refused, never guessed at; one that names an older format runs through the
// migration steps.
package config
