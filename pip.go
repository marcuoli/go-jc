package jc

import (
	"context"
	"strings"
)

func pipShow(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	var key string
	var value strings.Builder
	flush := func() {
		if key != "" {
			row[key] = nullable(strings.TrimRight(value.String(), " \r\t\n"))
		}
		key = ""
		value.Reset()
	}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "---" {
			flush()
			row = nil
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || s == "" {
			if key != "" {
				value.WriteByte('\n')
				value.WriteString(s)
			}
			continue
		}
		k, v, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		flush()
		if row == nil {
			row = object{}
			rows = append(rows, row)
		}
		key = fieldKey(k)
		value.WriteString(strings.TrimSpace(v))
	}
	flush()
	return rows, nil
}
