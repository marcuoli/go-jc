package jc

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

func sshConfig(server bool) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		row := map[string]any{}
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			i := strings.IndexAny(line, " \t=")
			if i < 1 {
				return nil, errors.New("expected SSH directive and value")
			}
			key := strings.ToLower(line[:i])
			value := strings.TrimLeft(line[i:], " \t=")
			if !server && (key == "host" || key == "match") {
				if len(row) > 0 {
					rows = append(rows, row)
				}
				row = map[string]any{}
				if key == "host" {
					row["host_list"] = strings.Fields(value)
				}
			}
			var v any = value
			if key == "port" {
				v = number(value, o.Raw)
			}
			if server && (key == "port" || key == "listenaddress" || key == "hostkey") || !server && key == "identityfile" {
				list, _ := row[key].([]any)
				row[key] = append(list, v)
			} else {
				row[key] = v
			}
		}
		if server {
			return row, nil
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
		return rows, nil
	}
}

func timestamp(_ context.Context, b []byte, _ Options) (any, error) {
	seconds, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return nil, err
	}
	instant := time.Unix(seconds, 0)
	return map[string]any{"naive": calendar(instant.Local(), false), "utc": calendar(instant.UTC(), true)}, nil
}
func calendar(t time.Time, utc bool) map[string]any {
	_, week := t.ISOWeek()
	r := map[string]any{
		"year": t.Year(), "month": t.Format("Jan"), "month_num": int(t.Month()), "day": t.Day(),
		"weekday": t.Format("Mon"), "weekday_num": (int(t.Weekday())+6)%7 + 1,
		"hour": (t.Hour()+11)%12 + 1, "hour_24": t.Hour(), "minute": t.Minute(), "second": t.Second(),
		"period": t.Format("PM"), "day_of_year": t.YearDay(), "week_of_year": week, "iso": t.Format("2006-01-02T15:04:05"),
	}
	if utc {
		r["utc_offset"] = t.Format("-0700")
		r["iso"] = t.Format("2006-01-02T15:04:05-07:00")
	}
	return r
}
