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
	"strconv"
	"strings"
)

var traceHeader = regexp.MustCompile("^traceroute6? to (\\S+) +\\(([^)]+)\\)(?: from [^,]+)?, (?:\\S+ )?(\\d+) hops max, (\\d+) byte packets")

func streamTrace(ctx context.Context, r io.Reader, raw, buffered bool, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 1<<20)
	seen := false
	var pending object
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !seen || !buffered && traceHeader.MatchString(line) {
			if pending != nil {
				if err := emit(Record{Data: pending}); err != nil {
					return err
				}
				pending = nil
			}
			if strings.HasPrefix(line, "traceroute") && !traceHeader.MatchString(line) {
				continue
			}
			if strings.Contains(line, "Warning:") {
				continue
			}
			m := traceHeader.FindStringSubmatch(line)
			if m == nil && (line[0] < '0' || line[0] > '9') {
				if !buffered {
					continue
				}
				return errors.New("invalid traceroute header")
			}
			header := object{"type": "header", "destination_ip": nil, "destination_name": nil, "max_hops": nil, "data_bytes": nil}
			if m != nil {
				header["destination_ip"], header["destination_name"], header["max_hops"], header["data_bytes"] = m[2], m[1], number(m[3], raw), number(m[4], raw)
			}
			if m != nil || buffered {
				if err := emit(Record{Data: header}); err != nil {
					return err
				}
			}
			seen = true
			if m != nil {
				continue
			}
		}
		fields := strings.Fields(line)
		probes := []any{}
		_, err := strconv.Atoi(fields[0])
		if pending != nil && (err != nil || strings.HasPrefix(scanner.Text(), "    ")) {
			probes = pending["probes"].([]any)
			fields = append([]string{asText(pending["hop"])}, fields...)
		} else {
			if pending != nil {
				if err := emit(Record{Data: pending}); err != nil {
					return err
				}
			}
			pending = object{"type": "hop", "hop": number(fields[0], raw)}
		}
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
				asn = number(strings.TrimPrefix(strings.Trim(token, "[]"), "AS"), raw)
				if token == "[*]" {
					asn = nil
				}
			case i+1 < len(fields) && fields[i+1] == "ms":
				probes = append(probes, map[string]any{"ip": ip, "name": host, "asn": asn, "annotation": nil, "rtt": rate(token, raw)})
				i++
			default:
				addr := strings.Trim(token, "()")
				if i+1 < len(fields) && strings.HasPrefix(fields[i+1], "(") {
					host = token
					continue
				}
				if _, err := netip.ParseAddr(addr); err == nil {
					ip = addr
					if addr == token {
						host = nil
					}
				} else {
					host, ip = nil, nil
				}
			}
		}
		if len(fields) < 2 {
			return fmt.Errorf("missing probes at hop %s", fields[0])
		}
		pending["probes"] = probes
	}
	if pending != nil && scanner.Err() == nil {
		return emit(Record{Data: pending})
	}
	return scanner.Err()
}
func trace(ctx context.Context, b []byte, o Options) (any, error) {
	result := map[string]any{}
	hops := []any{}
	err := streamTrace(ctx, bytes.NewReader(b), o.Raw, true, func(r Record) error {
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
