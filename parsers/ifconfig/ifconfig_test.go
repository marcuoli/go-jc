package ifconfig

import (
	"strings"
	"testing"
)

func TestArchive(t *testing.T) {
	const input = "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n inet 192.0.2.5 netmask 255.255.255.0\n inet6 fe80::1 prefixlen 64 scopeid 0x20<link>\n RX packets 0 bytes 9007199254740993\n"
	rows, err := ParseReader(t.Context(), strings.NewReader(input), 1024)
	if err != nil || len(rows) != 1 {
		t.Fatal(rows, err)
	}
	r := rows[0]
	if r.TXBytes != nil || *r.RXPackets != 0 || *r.RXBytes != 9007199254740993 || *r.IPv6[0].Mask != 64 || r.IPv4[0].Broadcast != nil {
		t.Fatal(r)
	}
	if _, err = ParseReader(t.Context(), strings.NewReader(input), 10); err == nil {
		t.Fatal("ignored input limit")
	}
}
