// Package ifconfig exposes interface observations from archived Unix output.
package ifconfig

import (
	"context"
	"io"

	jc "github.com/marcuoli/go-jc"
)

type Address struct {
	Address   string  `json:"address"`
	Mask      *string `json:"mask"`
	Broadcast *string `json:"broadcast"`
}

type IPv6Address struct {
	Address string  `json:"address"`
	Mask    *int    `json:"mask"`
	Scope   *string `json:"scope"`
	ScopeID *string `json:"scope_id"`
	Type    *string `json:"type"`
}

// Interface preserves missing counters separately from measured zeros.
type Interface struct {
	Name      string        `json:"name"`
	State     []string      `json:"state"`
	MTU       *uint64       `json:"mtu"`
	MAC       *string       `json:"mac_addr"`
	IPv4      []Address     `json:"ipv4"`
	IPv6      []IPv6Address `json:"ipv6"`
	RXBytes   *uint64       `json:"rx_bytes"`
	RXPackets *uint64       `json:"rx_packets"`
	RXErrors  *uint64       `json:"rx_errors"`
	RXDropped *uint64       `json:"rx_dropped"`
	TXBytes   *uint64       `json:"tx_bytes"`
	TXPackets *uint64       `json:"tx_packets"`
	TXErrors  *uint64       `json:"tx_errors"`
	TXDropped *uint64       `json:"tx_dropped"`
}

// ParseReader reads a single bounded archive entry without executing commands.
func ParseReader(ctx context.Context, r io.Reader, maxBytes int64) ([]Interface, error) {
	result, err := jc.ParseReader(ctx, "ifconfig", r, jc.WithMaxBytes(maxBytes))
	if err != nil {
		return nil, err
	}
	var rows []Interface
	if err = result.Decode(&rows); err != nil {
		return nil, err
	}
	return rows, nil
}
