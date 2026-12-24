package jc

import (
	"context"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"strings"
)

func parseIP(_ context.Context, b []byte, _ Options) (any, error) {
	s := strings.TrimSpace(string(b))
	host, _, cidr := strings.Cut(s, "/")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return nil, err
	}
	bits := ip.BitLen()
	prefix := netip.PrefixFrom(ip, bits)
	if cidr {
		prefix, err = netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
	}
	mask := net.CIDRMask(prefix.Bits(), bits)
	start := prefix.Masked().Addr()
	last := start.AsSlice()
	inverse := make([]byte, len(mask))
	for i, m := range mask {
		inverse[i] = ^m
		last[i] |= inverse[i]
	}
	end, _ := netip.AddrFromSlice(last)
	hostmask, _ := netip.AddrFromSlice(inverse)
	netmask, _ := netip.AddrFromSlice(mask)
	firstHost, lastHost := start, end
	count := new(big.Int).Lsh(big.NewInt(1), uint(bits-prefix.Bits()))
	if bits-prefix.Bits() > 1 {
		firstHost = start.Next()
		lastHost = end.Prev()
		count.Sub(count, big.NewInt(2))
	}
	version, sep := 4, "."
	if ip.Is6() {
		version, sep = 6, ":"
	}
	pieces := strings.Split(ip.StringExpanded(), sep)
	ptr := slices.Clone(pieces)
	suffix := ".in-addr.arpa"
	if ip.Is6() {
		ptr = strings.Split(strings.Join(pieces, ""), "")
		suffix = ".ip6.arpa"
	}
	slices.Reverse(ptr)
	reserved := netip.MustParsePrefix("240.0.0.0/4").Contains(ip) || ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) && !ip.IsPrivate() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
	private := ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || reserved
	for _, block := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15", "2001:db8::/32", "0.0.0.0/8"} {
		if netip.MustParsePrefix(block).Contains(ip) {
			private = true
		}
	}
	ints := map[string]*big.Int{}
	hex, binary := map[string]string{}, map[string]string{}
	row := map[string]any{"version": version, "max_prefix_length": bits, "ip_compressed": ip.String(), "ip_exploded": ip.StringExpanded(), "ip_split": pieces, "scope_id": nullable(ip.Zone()), "ipv4_mapped": nil, "six_to_four": nil, "teredo_client": nil, "teredo_server": nil, "dns_ptr": strings.Join(ptr, ".") + suffix, "cidr_netmask": prefix.Bits(), "hosts": count, "is_multicast": ip.IsMulticast(), "is_private": private, "is_global": !private && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip), "is_link_local": ip.IsLinkLocalUnicast(), "is_loopback": ip.IsLoopback(), "is_reserved": reserved, "is_unspecified": ip.IsUnspecified(), "int": ints, "hex": hex, "bin": binary}
	if ip.Is4In6() {
		row["ipv4_mapped"] = ip.Unmap().String()
	}
	for key, addr := range map[string]netip.Addr{"ip": ip, "network": start, "broadcast": end, "first_host": firstHost, "last_host": lastHost, "netmask": netmask, "hostmask": hostmask} {
		row[key] = addr.String()
		n := new(big.Int).SetBytes(addr.AsSlice())
		if key != "netmask" && key != "hostmask" {
			ints[key] = n
		}
		hex[key] = fmt.Sprintf("% x", addr.AsSlice())
		hex[key] = strings.ReplaceAll(hex[key], " ", ":")
		binary[key] = fmt.Sprintf("%0*b", bits, n)
	}
	return row, nil
}
