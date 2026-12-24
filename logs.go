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

var bsdLine = regexp.MustCompile("^(?:<([0-9]+)>)?([A-Z][a-z]{2} +[0-9]+ [0-9:]+) ([^ ]+) ([^ :(\\[]+)(.*)$")
var sysLine = regexp.MustCompile("^(?:<([0-9]+)>)?(?:([0-9]+) )?([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) ([^ ]+) (.*)$")
var accessLine = regexp.MustCompile(`^(\S+) (\S+) (.+?) \[([^\]]+)\] "((?:\\.|[^"\\])*|.*?)" (-|\d{3}) (-|\d+)\s?(?:"((?:\\.|[^"\\])*)"\s?)?(?:"((?:\\.|[^"\\])*)"\s?)?(.*)$`)

func logEntry(name, line string, raw bool, loc *time.Location) map[string]any {
	invalid := map[string]any{"unparsable": line}
	switch name {
	case "cef":
		return cef(line, raw, loc)
	case "syslog-bsd":
		m := bsdLine.FindStringSubmatch(line)
		if m == nil {
			return invalid
		}
		var priority any
		if len(m[1]) > 3 {
			return invalid
		}
		if m[1] != "" {
			priority = number(m[1], raw)
		}
		if strings.HasSuffix(m[3], ":") {
			return object{"priority": priority, "date": m[2], "hostname": strings.TrimSuffix(m[3], ":"), "tag": nil, "content": m[4] + m[5]}
		}
		return map[string]any{"priority": priority, "date": m[2], "hostname": m[3], "tag": m[4], "content": strings.TrimSpace(strings.TrimPrefix(m[5], ":"))}
	case "syslog":
		m := sysLine.FindStringSubmatch(line)
		if m == nil {
			return invalid
		}
		if m[3] != "-" {
			if _, err := time.Parse(time.RFC3339Nano, m[3]); err != nil {
				return invalid
			}
		}
		sd, msg, ok := structuredLog(m[8])
		if !ok {
			return invalid
		}
		m = append(m, msg)
		result := map[string]any{}
		for i, key := range []string{"priority", "version", "timestamp", "hostname", "appname", "proc_id", "msg_id", "structured_data", "message"} {
			s := m[i+1]
			switch {
			case s == "-" || s == "" && (i < 2 || key == "message"):
				result[key] = nil
			case key == "priority" || key == "version" || key == "proc_id":
				result[key] = number(s, raw)
			default:
				result[key] = s
			}
		}
		result["structured_data"] = sd
		if raw && sd != nil {
			result["structured_data"] = strings.TrimSuffix(m[8], " "+msg)
		}
		if !raw {
			if m[3] == "-" {
				return result
			}
			result["timestamp_epoch"] = nil
			result["timestamp_epoch_utc"] = nil
			if ts, err := time.Parse(time.RFC3339Nano, m[3]); err == nil {
				// jc emits a separate UTC epoch only for zero-offset captures.
				result["timestamp_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, loc).Unix()
				if _, offset := ts.Zone(); offset == 0 {
					result["timestamp_epoch_utc"] = ts.Unix()
				}
			}
		}
		return result
	default:
		m := accessLine.FindStringSubmatch(line)
		if m == nil {
			return invalid
		}
		ts, err := time.Parse("2/Jan/2006:15:04:05 -0700", m[4])
		if err != nil {
			return invalid
		}
		r := map[string]any{"host": m[1], "ident": m[2], "authuser": m[3], "date": m[4], "month": ts.Format("Jan"), "tz": m[4][len(m[4])-5:], "request": m[5], "status": number(m[6], raw), "bytes": number(m[7], raw), "referer": nullable(m[8]), "user_agent": nullable(m[9]), "extra": m[10]}
		for key, layout := range map[string]string{"day": "02", "year": "2006", "hour": "15", "minute": "04", "second": "05"} {
			r[key] = number(ts.Format(layout), raw)
		}
		if raw {
			r["day"], _, _ = strings.Cut(m[4], "/")
			spans := accessLine.FindStringSubmatchIndex(line)
			if spans[16] >= 0 {
				r["referer"] = m[8]
			}
			if spans[18] >= 0 {
				r["user_agent"] = m[9]
			}
		}
		if method, rest, ok := strings.Cut(strings.TrimRight(m[5], " "), " "); ok {
			r["request_method"] = method
			r["request_version"] = nil
			if i := strings.LastIndex(rest, " "); i >= 0 && (strings.HasPrefix(rest[i+1:], "HTTP/") || strings.HasPrefix(rest[i+1:], "HTTPS/")) {
				r["request_version"] = rest[i+1:]
				rest = rest[:i]
			}
			r["request_url"] = rest
		}
		if !raw {
			for _, key := range []string{"ident", "authuser", "bytes", "referer", "user_agent", "extra"} {
				if r[key] == "-" || r[key] == "" {
					r[key] = nil
				}
			}
			r["epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, loc).Unix()
			r["epoch_utc"] = nil
			if _, offset := ts.Zone(); offset == 0 {
				r["epoch_utc"] = ts.Unix()
			}
		}
		return r
	}
}

// CEF may contain a real extension named "unparsable". Only the
// single-field fallback record indicates a failed parse.
func malformedLog(row map[string]any) bool {
	_, found := row["unparsable"]
	return found && len(row) == 1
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
		data := logEntry(name, line, o.Raw, o.Location)
		if (o.Strict || o.recoverLine != nil) && malformedLog(data) {
			if err := o.rejected(line, fmt.Errorf("unrecognized %s record on line %d", name, lineNumber)); err != nil {
				return err
			}
			continue
		}
		if err := emit(Record{Data: data}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
