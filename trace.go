package jc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strings"
)

var traceHeader = regexp.MustCompile("^traceroute to (\\S+) \\(([^)]+)\\), (\\d+) hops max, (\\d+) byte packets")

func streamTrace(ctx context.Context, r io.Reader, raw bool, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 1<<20)
	seen := false
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !seen {
			m := traceHeader.FindStringSubmatch(line)
			if m == nil {
				return errors.New("invalid traceroute header")
			}
			header := map[string]any{"type": "header", "destination_ip": m[2], "destination_name": m[1], "max_hops": number(m[3], raw), "data_bytes": number(m[4], raw)}
			if err := emit(Record{Data: header}); err != nil {
				return err
			}
			seen = true
			continue
		}
		fields := strings.Fields(line)
		probes := []any{}
		var host, ip, asn any
		for i := 1; i < len(fields); i++ {
			token := fields[i]
			switch {
			case token == "*":
				continue
			case strings.HasPrefix(token, "!"):
				if len(probes) > 0 {
					probes[len(probes)-1].(map[string]any)["annotation"] = token
				}
			case strings.HasPrefix(token, "["):
				asn = strings.Trim(token, "[]")
			case i+1 < len(fields) && fields[i+1] == "ms":
				probes = append(probes, map[string]any{"ip": ip, "name": host, "asn": asn, "annotation": nil, "rtt": decimal(token, raw)})
				i++
			default:
				addr := strings.Trim(token, "()")
				if _, err := netip.ParseAddr(addr); err == nil {
					ip = addr
					if addr == token {
						host = nil
					}
				} else {
					host = token
				}
			}
		}
		if len(fields) < 2 {
			return fmt.Errorf("missing probes at hop %s", fields[0])
		}
		if err := emit(Record{Data: map[string]any{"type": "hop", "hop": number(fields[0], raw), "probes": probes}}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
func trace(ctx context.Context, b []byte, o Options) (any, error) {
	result := map[string]any{}
	hops := []any{}
	err := streamTrace(ctx, bytes.NewReader(b), o.Raw, func(r Record) error {
		row := r.Data.(map[string]any)
		kind := row["type"]
		delete(row, "type")
		if kind == "header" {
			result = row
		} else {
			hops = append(hops, row)
		}
		return nil
	})
	result["hops"] = hops
	return result, err
}
