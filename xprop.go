package jc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

var propertyHeader = regexp.MustCompile("^([^(: ]+)(?:[(]([^)]*)[)])? *[=:] *(.*)$")

func xProperties(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var props object
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if o.Raw && strings.HasPrefix(line, "\t") && len(rows) > 0 {
			prev := obj(rows[len(rows)-1])
			prev["value"] = strings.TrimLeft(asText(prev["value"])+"\n"+line, "\n")
			continue
		}
		if props != nil && strings.HasPrefix(line, "\t") {
			k, v, ok := strings.Cut(s, ": ")
			if !ok {
				k, v, _ = strings.Cut(strings.TrimSuffix(s, "."), " is ")
			}
			key := fieldKey(strings.ReplaceAll(k, "#", ""))
			props[key] = v
			if v == "True" || v == "False" {
				props[key] = v == "True"
			}
			continue
		}
		m := propertyHeader.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		r := object{"name": m[1], "type": nullable(m[2]), "value": m[3]}
		rows = append(rows, r)
		if o.Raw {
			continue
		}
		props = object{}
		r["properties"] = props
		r["message"] = ""
		r["value"] = []any{}
		if m[2] == "" {
			r["message"] = m[3]
			continue
		}
		v := strings.TrimPrefix(strings.TrimPrefix(m[3], "protocols  "), "window id # ")
		if m[1] == "WM_COMMAND" {
			v = strings.Trim(v, "{} ")
		}
		if v == "" {
			continue
		}
		if m[1] == "WM_NAME" || m[1] == "WM_ICON_NAME" || m[1] == "_NET_WM_NAME" || m[1] == "_NET_WM_ICON_NAME" {
			r["value"] = []string{strings.TrimSuffix(strings.TrimPrefix(v, "\""), "\"")}
			continue
		}
		for len(v) > 0 {
			var value any
			if v[0] == '"' {
				q, err := strconv.QuotedPrefix(v)
				if err != nil {
					value = v
					v = ""
				} else {
					value, _ = strconv.Unquote(q)
					v = strings.TrimLeft(v[len(q):], ", ")
				}
			} else {
				var item string
				item, v, _ = strings.Cut(v, ", ")
				value = item
				if m[2] == "INTEGER" || m[2] == "CARDINAL" {
					value = number(item, false)
				}
			}
			r["value"] = append(entries(r["value"]), value)
		}
	}
	return rows, nil
}
