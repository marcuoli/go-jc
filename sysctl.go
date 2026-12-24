package jc

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
)

var sysNumber = regexp.MustCompile("^-?(0|[1-9][0-9]*)([.][0-9]+)?$")

func parseSysctl(ctx context.Context, b []byte, o Options) (any, error) {
	r := object{}
	key := ""
	values := []string{}
	flush := func() {
		if key == "" {
			return
		}
		val := strings.Join(values, "\n")
		r[key] = val
		if !o.Raw && val != "" && strings.Trim(val, "0123456789") == "" {
			val = strings.TrimLeft(val, "0")
			if val == "" {
				val = "0"
			}
		}
		if !o.Raw && sysNumber.MatchString(val) {
			r[key] = json.Number(val)
		}
		values = values[:0]
	}
	for _, s := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s = strings.TrimSuffix(s, "\r")
		k, v, ok := strings.Cut(s, " = ")
		if !ok || strings.Contains(k, ": ") {
			k, v, ok = strings.Cut(s, ":")
			if !strings.Contains(k, ".") {
				ok = false
			}
			v = strings.TrimPrefix(v, " ")
		}
		if !ok || !strings.Contains(k, ".") || strings.ContainsAny(k, " \t") {
			if key != "" {
				values = append(values, s)
			}
			continue
		}
		if key != k {
			flush()
			key = k
		}
		values = append(values, v)
	}
	flush()
	return r, nil
}
