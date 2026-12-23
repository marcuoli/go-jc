package jc

import (
	"context"
	"regexp"
	"strings"
)

var processID = regexp.MustCompile("\\s+[0-9]+\\s+")

func parsePS(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var keys []string
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if keys == nil {
			keys = strings.Fields(strings.ToLower(line))
			continue
		}
		// The first column can be a display name containing spaces.
		if len(keys) > 1 && keys[1] == "pid" && (keys[0] == "user" || keys[0] == "uid") {
			if m := processID.FindStringIndex(strings.TrimSpace(line)); m != nil {
				line = strings.TrimSpace(line)
				f = append([]string{line[:m[0]]}, strings.Fields(line[m[0]:])...)
			}
		}
		if len(f) < len(keys) {
			continue
		}
		r := object{}
		for i, k := range keys {
			v := f[i]
			if i == len(keys)-1 {
				v = strings.Join(f[i:], " ")
			}
			switch k {
			case "%cpu", "%mem":
				if o.Raw {
					r[k] = v
				} else {
					r[k[1:]+"_percent"] = rate(v, false)
				}
			case "pid", "ppid", "c", "vsz", "rss":
				r[k] = number(v, o.Raw)
			case "tty", "tt":
				if !o.Raw && (v == "?" || v == "??") {
					r[k] = nil
				} else {
					r[k] = v
				}
			default:
				r[k] = v
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}
