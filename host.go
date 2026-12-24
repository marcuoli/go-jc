package jc

import (
	"context"
	"strings"
)

func parseHost(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		name, rest, ok := strings.Cut(s, " ")
		if !ok {
			continue
		}
		if name == "Nameserver" {
			row = object{"nameserver": strings.TrimSuffix(rest, ":")}
			rows = append(rows, row)
			continue
		}
		if v, ok := strings.CutPrefix(rest, "has SOA record "); ok {
			if row == nil || row["zone"] != nil {
				row = object{}
				rows = append(rows, row)
			}
			row["zone"] = name
			for i, p := range strings.Fields(v) {
				if i >= 7 {
					break
				}
				row[[]string{"mname", "rname", "serial", "refresh", "retry", "expire", "minimum"}[i]] = number(p, o.Raw)
			}
			continue
		}
		var k, v string
		switch {
		case strings.HasPrefix(rest, "has address "):
			k = "address"
			v = rest[len("has address "):]
		case strings.HasPrefix(rest, "has IPv6 address "):
			k = "v6-address"
			v = rest[len("has IPv6 address "):]
		case strings.HasPrefix(rest, "mail is handled by "):
			k = "mail"
			_, v, _ = strings.Cut(rest[len("mail is handled by "):], " ")
		case strings.HasPrefix(rest, "descriptive text "):
			k = "text"
			v = strings.TrimSuffix(strings.TrimPrefix(rest[len("descriptive text "):], "\""), "\"")
		default:
			continue
		}
		if row == nil || row["hostname"] != name {
			row = object{"hostname": name}
			rows = append(rows, row)
		}
		row[k] = append(entries(row[k]), v)
	}
	return rows, nil
}
