package jc

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

var bsdLine = regexp.MustCompile("^(?:<([0-9]+)>)?([A-Z][a-z]{2} +[0-9]+ [0-9:]+) ([^ ]+) ([^ :\\[]+)(.*)$")
var sysLine = regexp.MustCompile("^<([0-9]+)>([0-9]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) (-|(?:\\[.*\\])+)(?: (.*))?$")
var accessLine = regexp.MustCompile(`^(\S+) (\S+) (\S+) \[([^\]]+)\] "([^"]*)" (\S+) (\S+)(?: "([^"]*)" "([^"]*)")?(.*)$`)

func logEntry(name, line string, raw bool) map[string]any {
	invalid := map[string]any{"unparsable": line}
	switch name {
	case "cef":
		return cef(line, raw)
	case "syslog-bsd":
		m := bsdLine.FindStringSubmatch(line)
		if m == nil {
			return invalid
		}
		var priority any
		if m[1] != "" {
			priority = number(m[1], raw)
		}
		return map[string]any{"priority": priority, "date": m[2], "hostname": m[3], "tag": m[4], "content": strings.TrimSpace(strings.TrimPrefix(m[5], ":"))}
	case "syslog":
		m := sysLine.FindStringSubmatch(line)
		if m == nil {
			return invalid
		}
		result := map[string]any{}
		for i, key := range []string{"priority", "version", "timestamp", "hostname", "appname", "proc_id", "msg_id", "structured_data", "message"} {
			s := m[i+1]
			switch {
			case s == "-":
				result[key] = nil
			case key == "priority" || key == "version" || key == "proc_id":
				result[key] = number(s, raw)
			default:
				result[key] = s
			}
		}
		if !raw {
			result["timestamp_epoch"] = nil
			result["timestamp_epoch_utc"] = nil
			if ts, err := time.Parse(time.RFC3339Nano, m[3]); err == nil {
				// jc emits both the original wall clock interpreted locally and the zoned instant.
				result["timestamp_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, time.Local).Unix()
				result["timestamp_epoch_utc"] = ts.Unix()
			}
		}
		return result
	default:
		m := accessLine.FindStringSubmatch(line)
		if m == nil {
			return invalid
		}
		ts, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[4])
		if err != nil {
			return invalid
		}
		r := map[string]any{"host": m[1], "ident": m[2], "authuser": m[3], "date": m[4], "month": ts.Format("Jan"), "tz": ts.Format("-0700"), "request": m[5], "status": number(m[6], raw), "bytes": number(m[7], raw), "referer": nullable(m[8]), "user_agent": nullable(m[9]), "extra": m[10]}
		for key, layout := range map[string]string{"day": "02", "year": "2006", "hour": "15", "minute": "04", "second": "05"} {
			r[key] = number(ts.Format(layout), raw)
		}
		if parts := strings.Fields(m[5]); len(parts) == 3 {
			r["request_method"] = parts[0]
			r["request_url"] = parts[1]
			r["request_version"] = parts[2]
		}
		if !raw {
			for _, key := range []string{"ident", "authuser", "bytes", "referer", "user_agent", "extra"} {
				if r[key] == "-" || r[key] == "" {
					r[key] = nil
				}
			}
			r["epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, time.Local).Unix()
			r["epoch_utc"] = nil
		}
		return r
	}
}
func streamLog(ctx context.Context, name string, r io.Reader, o Options, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 16<<20)
	for lineNumber := 1; scanner.Scan(); lineNumber++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		data := logEntry(name, line, o.Raw)
		if _, invalid := data["unparsable"]; invalid && o.Strict {
			return fmt.Errorf("unrecognized %s record on line %d", name, lineNumber)
		}
		if err := emit(Record{Data: data}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
