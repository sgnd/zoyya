// Package managed is the managed tier of zoyya: the signed policy an admin
// gives a device, the admin keys the device pins, and the root-owned state
// that holds them.
//
// A policy file is a header line, one line per signature, a blank line and a
// TOML body (Parse says the format). Signatures are Ed25519 and ML-DSA-65
// together (Alg); each names its key by fingerprint and the message it signs
// names the key and the algorithm too.
//
// A device pins at least two admin keys (Link). A new policy applies only
// when a pinned key signed it, its version is higher than the held one and
// it was not issued before the time floor, the newest issued-at the device
// has seen (Device.Apply). A policy that replaces the pinned keys needs the
// signatures of two pinned keys and one of a key of the new set. A policy
// issued more than ten minutes after the device clock is refused. A refused policy leaves the held one in
// force: MANAGED_INVALID for a file or signature fault, MANAGED_OUTDATED for
// a version or time that is not newer.
//
// Source hands the held policy to the config store, which lays it over the
// person's rules and settings: a managed deny is final, a local rule can
// only tighten a managed one, the stricter mode is in force, and a managed
// setting is locked.
//
// Linking and fetching: an enrol file (ParseEnrol) or a place and keys
// link the device; a place is a file directly in the machine's policy
// folder or an https URL (ParsePlace); package fetch reads it with bounds. Pull
// applies a newer signed policy and keeps the held one on every failure;
// Stale and Expired are the freshness rule.
//
// Not here yet: quarantine, break-glass codes, jobs and the device key.
package managed
