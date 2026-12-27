package geo

import (
	"errors"
	"fmt"
)

// The MaxMind DB data types this reader knows.
const (
	typeExtended = 0
	typePointer  = 1
	typeString   = 2
	typeDouble   = 3
	typeBytes    = 4
	typeUint16   = 5
	typeUint32   = 6
	typeMap      = 7
	typeInt32    = 8
	typeUint64   = 9
	typeUint128  = 10
	typeArray    = 11
	typeBool     = 14
	typeFloat    = 15
)

var errShort = errors.New("a value runs past the end of its section")

// field is one value's head: its type and size, and where its payload
// starts. A pointer's size is the offset it points to.
type field struct {
	typ  int
	size int
	at   int
}

// head reads the head of the value at off in sec.
func head(sec []byte, off int) (field, error) {
	if off < 0 || off >= len(sec) {
		return field{}, errShort
	}
	ctrl := sec[off]
	off++
	typ := int(ctrl >> 5)
	if typ == typePointer {
		return pointer(sec, ctrl, off)
	}
	if typ == typeExtended {
		if off >= len(sec) {
			return field{}, errShort
		}
		typ = 7 + int(sec[off])
		off++
		if typ < typeInt32 { // an extended type is 8 and up
			return field{}, fmt.Errorf("extended type %d", typ)
		}
	}
	size := int(ctrl & 0x1f)
	if size >= 29 {
		n := size - 28 // 1, 2 or 3 more bytes
		if off+n > len(sec) {
			return field{}, errShort
		}
		v := 0
		for _, b := range sec[off : off+n] {
			v = v<<8 | int(b)
		}
		off += n
		size = [...]int{29, 285, 65821}[n-1] + v
	}
	return field{typ: typ, size: size, at: off}, nil
}

// pointer reads a pointer whose control byte is ctrl and whose bytes start
// at off.
func pointer(sec []byte, ctrl byte, off int) (field, error) {
	n := int(ctrl>>3&3) + 1
	if off+n > len(sec) {
		return field{}, errShort
	}
	v := 0
	if n < 4 {
		v = int(ctrl & 7)
	}
	for _, b := range sec[off : off+n] {
		v = v<<8 | int(b)
	}
	v += [...]int{0, 2048, 526336, 0}[n-1]
	return field{typ: typePointer, size: v, at: off + n}, nil
}

// resolve reads the head at off, following one pointer.
func resolve(sec []byte, off int) (field, error) {
	f, err := head(sec, off)
	if err != nil || f.typ != typePointer {
		return f, err
	}
	f, err = head(sec, f.size)
	if err == nil && f.typ == typePointer {
		return f, errors.New("a pointer points to a pointer")
	}
	return f, err
}

// skip returns the offset after the value at off. It does not follow
// pointers: a pointer ends where its own bytes end.
func skip(sec []byte, off, depth int) (int, error) {
	if depth > maxDepth {
		return 0, errors.New("values nest too deep")
	}
	f, err := head(sec, off)
	if err != nil {
		return 0, err
	}
	end := f.at
	switch f.typ {
	case typePointer, typeBool:
	case typeDouble:
		end += 8
	case typeFloat:
		end += 4
	case typeString, typeBytes, typeUint16, typeUint32, typeInt32, typeUint64, typeUint128:
		end += f.size
	case typeMap, typeArray:
		n := f.size
		if f.typ == typeMap {
			n *= 2
		}
		for range n {
			if end, err = skip(sec, end, depth+1); err != nil {
				return 0, err
			}
		}
	default:
		return 0, fmt.Errorf("data type %d", f.typ)
	}
	if end > len(sec) {
		return 0, errShort
	}
	return end, nil
}

// find follows path through the maps from the value at off and returns the
// head of the value at its end.
func find(sec []byte, off int, path ...string) (field, error) {
	f, err := resolve(sec, off)
	for _, key := range path {
		if err != nil {
			return f, err
		}
		if f.typ != typeMap {
			return f, fmt.Errorf("no map holds %q", key)
		}
		at, found := f.at, false
		for range f.size {
			k, err := resolve(sec, at)
			if err != nil {
				return f, err
			}
			if k.typ != typeString || k.at+k.size > len(sec) {
				return f, errors.New("a map key is not a string")
			}
			match := string(sec[k.at:k.at+k.size]) == key
			if at, err = skip(sec, at, 0); err != nil { // past the key
				return f, err
			}
			if match {
				f, err = resolve(sec, at)
				found = true
				break
			}
			if at, err = skip(sec, at, 0); err != nil { // past the value
				return f, err
			}
		}
		if !found {
			return f, fmt.Errorf("no key %q", key)
		}
	}
	return f, err
}

// stringAt is the string at the end of path.
func stringAt(sec []byte, off int, path ...string) (string, error) {
	f, err := find(sec, off, path...)
	switch {
	case err != nil:
		return "", err
	case f.typ != typeString:
		return "", errors.New("not a string")
	case f.at+f.size > len(sec):
		return "", errShort
	}
	return string(sec[f.at : f.at+f.size]), nil
}

// uintAt is the unsigned whole number at the end of path.
func uintAt(sec []byte, off int, path ...string) (uint64, error) {
	f, err := find(sec, off, path...)
	switch {
	case err != nil:
		return 0, err
	case f.typ != typeUint16 && f.typ != typeUint32 && f.typ != typeUint64:
		return 0, errors.New("not an unsigned number")
	case f.size > 8 || f.at+f.size > len(sec):
		return 0, errShort
	}
	var v uint64
	for _, b := range sec[f.at : f.at+f.size] {
		v = v<<8 | uint64(b)
	}
	return v, nil
}
