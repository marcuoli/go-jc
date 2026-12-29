package jc

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

func decimal(s string, raw bool) any {
	if !raw && strings.Contains(s, ".") {
		if n, e := strconv.ParseFloat(s, 64); e == nil {
			return n
		}
	}
	return number(s, raw)
}

func systemTable(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		if name == "asciitable" || name == "asciitable-m" {
			return asciiRows(ctx, string(b), name == "asciitable-m", o.Raw)
		}
		var keys []string
		rows := []any{}
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.Trim(line, "+-=| ") == "" {
				continue
			}
			f := strings.Fields(line)
			if strings.HasPrefix(line, "|") {
				f = strings.Split(strings.Trim(line, "|"), "|")
				for j := range f {
					f[j] = strings.TrimSpace(f[j])
				}
			}
			if keys == nil {
				keys = f
				if name == "systemctl-luf" && len(keys) > 1 && keys[0] == "UNIT" && keys[1] == "FILE" {
					keys = append([]string{"unit_file"}, keys[2:]...)
				}
				if !o.Raw || strings.HasPrefix(name, "systemctl") || name == "ntpq" {
					for j, k := range keys {
						keys[j] = strings.ToLower(strings.ReplaceAll(k, " ", "_"))
					}
				}
				continue
			}
			if strings.HasPrefix(name, "systemctl") && strings.HasSuffix(line, "listed.") {
				break
			}
			row := map[string]any{}
			if name == "systemctl-ls" {
				for j, v := range f {
					if j > 0 && strings.HasSuffix(v, ".socket") {
						row["listen"] = strings.Join(f[:j], " ")
						row["unit"] = v
						if j+1 < len(f) {
							row["activates"] = strings.Join(f[j+1:], " ")
						}
						rows = append(rows, row)
						break
					}
				}
				continue
			}
			if name == "ntpq" {
				for _, cell := range f {
					if cell == "" {
						return nil, fmt.Errorf("empty ntpq field on line %d", i+1)
					}
				}
				if len(f) > len(keys) && len(keys) > 0 {
					n := len(f) - len(keys) + 1
					f = append([]string{strings.Join(f[:n], "_")}, f[n:]...)
				}
				state := " "
				if strings.ContainsAny(f[0][:1], "*+#ox-.") {
					state = f[0][:1]
					f[0] = f[0][1:]
				}
				if o.Raw {
					row["s"] = state
					if state == " " {
						row["s"] = "~"
					}
				} else {
					row["state"] = nullable(strings.TrimSpace(state))
				}
			}
			if len(f) != len(keys) {
				return nil, fmt.Errorf("unexpected %s column count on line %d", name, i+1)
			}
			for j, k := range keys {
				switch {
				case name == "ntpq" && j >= 2:
					v := f[j]
					row[k] = decimal(v, o.Raw)
					if !o.Raw {
						if j >= 7 {
							row[k] = rate(v, false)
						}
						if k == "when" || k == "poll" {
							if v == "-" || v == "INF" {
								row[k] = nil
							} else if mult := map[byte]int64{'y': 31557600, 'm': 60, 'h': 3600, 'd': 86400, 's': 1}[v[len(v)-1]]; mult != 0 {
								if n, ok := number(v[:len(v)-1], false).(int64); ok {
									row[k] = n * mult
								}
							}
						}
					}
				case k == "job" && name == "systemctl-lj":
					row[k] = number(f[j], o.Raw)
				default:
					row[k] = f[j]
				}
			}
			rows = append(rows, row)
		}
		return rows, nil
	}
}

func upsc(ctx context.Context, b []byte, o Options) (any, error) {
	values := map[string]any{}
	for i, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("invalid UPS attribute at line %d", i+1)
		}
		field := strings.ReplaceAll(key, ".", "_")
		v = strings.TrimSpace(v)
		values[field] = number(v, o.Raw)
		if fmt.Sprint(values[field]) != v {
			values[field] = v
		}
		if strings.Contains(v, ".") && fmt.Sprint(rate(v, false)) == v {
			values[field] = rate(v, o.Raw)
		}
	}
	return values, nil
}
