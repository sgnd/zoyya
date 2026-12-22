// Package names gives connections their host names, from DNS answers only:
// the parser of DNS messages (golang.org/x/net/dns/dnsmessage, with caps on
// size and records), the queries that wait for their answer, the two maps
// of names (the name each process asked for, and up to eight names per
// address machine-wide), the pool of lookups that confirm a name, and the
// rule that lets a name tighten a verdict at once but allow only once
// zoyyad confirmed it. It has no platform code: the sensor of each system
// hands it the DNS packets it saw.
//
// A name is a claim, never proof: a remote party can spoof the configured
// resolver's address to the port and query id a program chose, and a
// program can answer its own query in a network namespace of its own. So
// an answer counts only when its socket lives in the host network
// namespace, it comes from a configured resolver and it matches a query
// on the same socket; and even then a name makes an allow rule match only
// after zoyyad looked it up itself and found the connection's address.
package names
