package names

import (
	"bufio"
	"bytes"
	"net/netip"
	"strings"
)

// maxResolvers bounds the resolvers read from one file.
const maxResolvers = 16

// ParseResolvConf returns the addresses of the nameserver lines of a
// resolv.conf, the format of /etc/resolv.conf and of the list of upstream
// servers systemd-resolved writes. A line that does not parse is skipped. A
// zone after % is dropped: the address alone is compared.
func ParseResolvConf(b []byte) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() && len(out) < maxResolvers {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil {
			continue
		}
		out = append(out, a.WithZone("").Unmap())
	}
	return out
}
