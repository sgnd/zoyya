package linux

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

// The sock_diag messages of the join (linux/inet_diag.h, linux/sock_diag.h),
// written and read here by hand, so the layout is in one place and tested
// on every system.
const (
	sockDiagByFamily  = 20 // SOCK_DIAG_BY_FAMILY
	inetDiagReqSize   = 56 // struct inet_diag_req_v2
	inetDiagMsgSize   = 72 // struct inet_diag_msg
	inetDiagBytecode  = 1  // INET_DIAG_REQ_BYTECODE
	inetDiagBCSrcGE   = 2  // INET_DIAG_BC_S_GE
	inetDiagBCSrcLE   = 3  // INET_DIAG_BC_S_LE
	tcpEstablished    = 1  // TCP_ESTABLISHED: a connected UDP socket's state too
	allStates         = 0xffffffff
	afInetDiag        = 2  // AF_INET
	afInet6Diag       = 10 // AF_INET6
	inetDiagNoCookie0 = 0xffffffff
)

// diagSock is one socket sock_diag listed: its cookie, its local and
// remote ends, and its state.
type diagSock struct {
	Cookie   uint64
	Src, Dst netip.AddrPort
	State    uint8
}

// diagRequest is an inet_diag_req_v2 for family and proto. With exact, the
// id names one socket by both ends (a lookup, not a dump), and carries
// INET_DIAG_NOCOOKIE so the kernel does not compare cookies.
func diagRequest(family, proto uint8, exact *flow) []byte {
	b := make([]byte, inetDiagReqSize)
	b[0], b[1] = family, proto
	binary.NativeEndian.PutUint32(b[4:], allStates)
	if exact != nil {
		binary.BigEndian.PutUint16(b[8:], exact.Src.Port())
		binary.BigEndian.PutUint16(b[10:], exact.Dst.Port())
		putDiagAddr(b[12:28], exact.Src.Addr())
		putDiagAddr(b[28:44], exact.Dst.Addr())
		binary.NativeEndian.PutUint32(b[48:], inetDiagNoCookie0)
		binary.NativeEndian.PutUint32(b[52:], inetDiagNoCookie0)
	}
	return b
}

// putDiagAddr writes an address as sock_diag holds it: IPv4 in the first
// four bytes, IPv6 in all sixteen.
func putDiagAddr(b []byte, a netip.Addr) {
	if a.Is4() {
		v := a.As4()
		copy(b, v[:])
		return
	}
	v := a.As16()
	copy(b, v[:])
}

// portFilter is the bytecode attribute that keeps the sockets whose local
// port is port: S_GE then S_LE. On a true test the program goes to the next
// op; on a false one it jumps 4 bytes past its end, which the kernel reads
// as a reject (inet_diag_bc_run accepts only when it ends exactly at 0).
func portFilter(port uint16) []byte {
	const opLen = 4
	prog := make([]byte, 0, 4*opLen)
	op := func(code, yes uint8, no uint16) {
		prog = append(prog, code, yes)
		prog = binary.NativeEndian.AppendUint16(prog, no)
	}
	op(inetDiagBCSrcGE, 2*opLen, 4*opLen+4)
	op(0, 0, port)
	op(inetDiagBCSrcLE, 2*opLen, 2*opLen+4)
	op(0, 0, port)
	// The netlink attribute around it.
	attr := binary.NativeEndian.AppendUint16(nil, uint16(4+len(prog)))
	attr = binary.NativeEndian.AppendUint16(attr, inetDiagBytecode)
	return append(attr, prog...)
}

// parseDiagMsg reads one inet_diag_msg.
func parseDiagMsg(b []byte) (diagSock, error) {
	if len(b) < inetDiagMsgSize {
		return diagSock{}, fmt.Errorf("a sock_diag answer of %d bytes, want %d", len(b), inetDiagMsgSize)
	}
	var src, dst netip.Addr
	switch b[0] {
	case afInetDiag:
		src, dst = netip.AddrFrom4([4]byte(b[8:12])), netip.AddrFrom4([4]byte(b[24:28]))
	case afInet6Diag:
		src, dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
	default:
		return diagSock{}, fmt.Errorf("a sock_diag answer of family %d", b[0])
	}
	// sock_diag_save_cookie: the low half first, each in host order.
	cookie := uint64(binary.NativeEndian.Uint32(b[44:])) | uint64(binary.NativeEndian.Uint32(b[48:]))<<32
	return diagSock{
		Cookie: cookie,
		Src:    netip.AddrPortFrom(src, binary.BigEndian.Uint16(b[4:])),
		Dst:    netip.AddrPortFrom(dst, binary.BigEndian.Uint16(b[6:])),
		State:  b[1],
	}, nil
}

// sameAddr compares two addresses with IPv4-mapped IPv6 read as IPv4.
func sameAddr(a, b netip.Addr) bool { return a.Unmap() == b.Unmap() }

// mayHaveSent tells whether a UDP socket bound to local could have sent a
// packet from src: bound to that address (or its IPv4-mapped form), or to
// a wildcard of a family that reaches it. A socket on the same port bound
// to another address could not.
func mayHaveSent(local netip.Addr, src netip.Addr) bool {
	if sameAddr(local, src) {
		return true
	}
	if !local.IsUnspecified() {
		return false
	}
	// 0.0.0.0 reaches IPv4 only; :: reaches IPv6, and IPv4 unless the
	// socket is IPV6_V6ONLY, which sock_diag does not show: counting it
	// can only make the join find more sockets, and so stay unknown.
	return local.Is6() || src.Unmap().Is4()
}
