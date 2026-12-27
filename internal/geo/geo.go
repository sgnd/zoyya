// Package geo answers the country of an IP address from a country
// database in the MaxMind DB format (mmdb), such as DB-IP's IP to Country
// Lite. It reads the file once into memory and looks nothing up on the
// network.
//
// The country is where the address block is registered or routed, not
// where a person is.
//
// The reader is small on purpose: it walks the search tree and reads the
// one value it needs, country.iso_code. Every read is bounded by the
// file, so a damaged or hostile file gives an error or "no country", never
// a panic.
package geo

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"
)

// Unknown is the country of an address the database does not hold, or of
// every address when there is no database.
const Unknown = "unknown"

// MaxFileBytes bounds the database zoyyad reads into memory. DB-IP's
// country file is about 8 MB.
const MaxFileBytes = 64 << 20

// maxDepth bounds how deep values nest; a country record is three deep.
const maxDepth = 16

// metaStart marks the start of the metadata, near the end of the file.
var metaStart = []byte("\xab\xcd\xefMaxMind.com")

// DB is an opened country database. Its methods may be called from many
// goroutines at once; nothing in it changes after Open.
type DB struct {
	buf        []byte // the whole file
	tree       []byte // the search tree
	data       []byte // the data section
	nodes      uint32 // node_count
	recordBits uint32 // record_size: 24, 28 or 32
	v4Start    uint32 // the node of ::/96, where IPv4 addresses start
	ipv6       bool
	// Built is when the data was built; zero when the file does not say.
	Built time.Time
	// Type is the database_type the file names.
	Type string
}

// Open reads the database at path.
func Open(path string) (*DB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(buf) > MaxFileBytes {
		return nil, fmt.Errorf("the country database is larger than %d bytes", MaxFileBytes)
	}
	return Parse(buf)
}

// Parse reads a database held in buf. The DB keeps buf: do not change it.
func Parse(buf []byte) (*DB, error) {
	i := bytes.LastIndex(buf, metaStart)
	if i < 0 {
		return nil, errors.New("not a MaxMind DB file: no metadata")
	}
	meta := buf[i+len(metaStart):]
	db := &DB{buf: buf}
	nodes, err := uintAt(meta, 0, "node_count")
	if err != nil {
		return nil, err
	}
	bits, err := uintAt(meta, 0, "record_size")
	if err != nil {
		return nil, err
	}
	ver, err := uintAt(meta, 0, "ip_version")
	if err != nil {
		return nil, err
	}
	switch {
	case bits != 24 && bits != 28 && bits != 32:
		return nil, fmt.Errorf("record size %d is not 24, 28 or 32", bits)
	case ver != 4 && ver != 6:
		return nil, fmt.Errorf("IP version %d is not 4 or 6", ver)
	case nodes == 0 || nodes > uint64(len(buf)):
		return nil, fmt.Errorf("node count %d does not fit the file", nodes)
	}
	treeLen := nodes * bits / 4 // two records of bits each per node
	if treeLen+16 > uint64(i) {
		return nil, errors.New("the search tree does not fit the file")
	}
	db.nodes, db.recordBits, db.ipv6 = uint32(nodes), uint32(bits), ver == 6
	db.tree = buf[:treeLen]
	db.data = buf[treeLen+16 : i]
	if epoch, err := uintAt(meta, 0, "build_epoch"); err == nil && epoch < 1<<40 {
		db.Built = time.Unix(int64(epoch), 0).UTC()
	}
	if t, err := stringAt(meta, 0, "database_type"); err == nil {
		db.Type = t
	}
	if db.ipv6 {
		n := uint32(0)
		for i := 0; i < 96 && n < db.nodes; i++ {
			n = db.record(n, 0)
		}
		db.v4Start = n
	}
	return db, nil
}

// Country is the ISO 3166-1 alpha-2 code of addr's country, in capitals,
// or Unknown. A nil DB answers Unknown.
func (db *DB) Country(addr netip.Addr) string {
	if db == nil || !addr.IsValid() {
		return Unknown
	}
	addr = addr.Unmap()
	var bits []byte
	n := uint32(0)
	switch {
	case addr.Is4() && db.ipv6:
		n = db.v4Start
		a := addr.As4()
		bits = a[:]
	case addr.Is4():
		a := addr.As4()
		bits = a[:]
	case db.ipv6:
		a := addr.As16()
		bits = a[:]
	default:
		return Unknown
	}
	for i := 0; i < len(bits)*8 && n < db.nodes; i++ {
		n = db.record(n, (bits[i/8]>>(7-i%8))&1)
	}
	if n <= db.nodes { // == nodes: no data for this address
		return Unknown
	}
	off := uint64(n) - uint64(db.nodes) - 16
	if off >= uint64(len(db.data)) {
		return Unknown
	}
	code, err := stringAt(db.data, int(off), "country", "iso_code")
	if err != nil || !isCode(code) {
		return Unknown
	}
	return code
}

// isCode says code is two capital letters.
func isCode(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}

// record is the left (bit 0) or right (bit 1) record of node n.
func (db *DB) record(n uint32, bit byte) uint32 {
	size := db.recordBits / 4 // bytes per node
	off := uint64(n) * uint64(size)
	if off+uint64(size) > uint64(len(db.tree)) {
		return db.nodes // no data
	}
	b := db.tree[off : off+uint64(size)]
	switch db.recordBits {
	case 24:
		if bit == 0 {
			return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3])<<16 | uint32(b[4])<<8 | uint32(b[5])
	case 28:
		if bit == 0 {
			return uint32(b[3]&0xf0)<<20 | uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
		}
		return uint32(b[3]&0x0f)<<24 | uint32(b[4])<<16 | uint32(b[5])<<8 | uint32(b[6])
	default:
		if bit == 0 {
			return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
		}
		return uint32(b[4])<<24 | uint32(b[5])<<16 | uint32(b[6])<<8 | uint32(b[7])
	}
}
