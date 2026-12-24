package jc

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

func cron(withUser bool) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		if strings.TrimSpace(string(b)) == "" {
			return object{}, nil
		}
		variables, schedule, aliases := []any{}, []any{}, []any{}
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if key, value, ok := strings.Cut(line, "="); ok && !strings.ContainsAny(strings.TrimSpace(key), " \t") {
				value = strings.TrimSpace(value)
				if !o.Raw {
					value = strings.Trim(value, "\"")
				}
				variables = append(variables, object{"name": strings.TrimSpace(key), "value": value})
				continue
			}
			invalid := fmt.Errorf("invalid schedule line %d", i+1)
			row := map[string]any{}
			fields := []string{"minute", "hour", "day_of_month", "month", "day_of_week"}
			alias := strings.HasPrefix(line, "@")
			if alias {
				fields = []string{"occurrence"}
			}
			if withUser {
				fields = append(fields, "user")
			}
			for _, key := range fields {
				j := strings.IndexAny(line, " \t")
				if j < 0 && alias {
					if key == "occurrence" {
						row[key] = strings.TrimPrefix(line, "@")
					} else {
						row[key] = nullable(line)
					}
					line = ""
					continue
				}
				if j < 0 {
					return nil, invalid
				}
				v := line[:j]
				line = strings.TrimSpace(line[j:])
				switch {
				case key == "occurrence":
					row[key] = strings.TrimPrefix(v, "@")
				case key == "user" || o.Raw:
					row[key] = v
				default:
					row[key] = strings.Split(v, ",")
				}
			}
			row["command"] = nullable(line)
			if alias {
				aliases = append(aliases, row)
			} else {
				schedule = append(schedule, row)
			}
		}
		return map[string]any{"variables": variables, "schedule": append(schedule, aliases...)}, nil
	}
}

var playlistAttribute = regexp.MustCompile(`([\w-]+)="([^"]*)"`)

func playlist(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	item := map[string]any{}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#EXTINF:") {
			duration, title := line[8:], ""
			quoted := false
			for i, c := range duration {
				if c == '"' {
					quoted = !quoted
				}
				if c == ',' && !quoted {
					title = duration[i+1:]
					duration = duration[:i]
					break
				}
			}
			seconds, attrs, _ := strings.Cut(duration, " ")
			item["runtime"] = number(seconds, o.Raw)
			for _, m := range playlistAttribute.FindAllStringSubmatch(attrs, -1) {
				item[m[1]] = m[2]
			}
			item["display"] = strings.TrimSpace(title)
		} else if line != "" && !strings.HasPrefix(line, "#") {
			item["path"] = line
			rows = append(rows, item)
			item = map[string]any{}
		}
	}
	return rows, nil
}
