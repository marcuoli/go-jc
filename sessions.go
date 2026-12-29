package jc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var loginStamp = regexp.MustCompile("(?:Sun|Mon|Tue|Wed|Thu|Fri|Sat) [A-Z][a-z]{2} +[0-9]+ [0-9]{2}:[0-9]{2}(?::[0-9]{2} [0-9]{4})?")
var terminal = regexp.MustCompile("(?:^|\\s)(pts/[^ ]+|tty[^ ]+|ssh:notty|system boot|system down|console|\\(to lvl [0-9]\\)|ftp|:0)(?: +|$)")

func parseLast(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var prefix strings.Builder
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			if len(rows) > 0 {
				prefix.WriteByte('\n')
			}
			continue
		}
		var m []int
		// A hostname may itself contain a timestamp. A full logout follows a dash.
		for _, hit := range loginStamp.FindAllStringIndex(line, -1) {
			if m != nil && strings.TrimSpace(line[m[1]:hit[0]]) == "-" {
				break
			}
			m = hit
		}
		if m != nil && m[0] < 9 && strings.Contains(line, " - ") && !strings.Contains(line, "(") {
			m = nil
		}
		if m == nil {
			prefix.WriteString(line)
			prefix.WriteByte('\n')
			continue
		}
		pre := line[:m[0]]
		if strings.TrimSpace(pre) == "utx.log begins" || strings.TrimSpace(pre) == "wtmp begins" || strings.TrimSpace(pre) == "btmp begins" {
			continue
		}
		user, tty, host := "", "", ""
		matches := terminal.FindAllStringSubmatchIndex(pre, -1)
		if len(matches) > 0 {
			hit := matches[len(matches)-1]
			user = strings.TrimSpace(pre[:hit[2]])
			tty = pre[hit[2]:hit[3]]
			start := hit[2] + 13
			if start >= hit[3] && start <= len(pre) && len(pre)-start >= 16 && strings.TrimSpace(pre[hit[3]:start]) == "" {
				host = strings.TrimRight(pre[start:], " ")
			} else {
				host = strings.TrimSpace(pre[hit[3]:])
			}
		} else {
			f := strings.Fields(pre)
			if len(f) == 0 {
				continue
			}
			user = f[0]
			if len(f) > 1 {
				host = strings.Join(f[1:], " ")
			}
		}
		if strings.TrimSpace(pre) == "boot time" {
			user = "boot time"
			host = ""
		}
		if !o.Raw && strings.HasPrefix(host, ":") && !strings.HasPrefix(host, "::") {
			host = "CONSOLE" + host
		}
		if host == "~" {
			host = ""
		}
		if o.Raw && tty == "" && host == "" && (user == "boot time" || user == "reboot" || user == "shutdown") {
			tty = "~"
			host = "-"
			user = strings.ReplaceAll(user, " ", "_")
		}
		user = prefix.String() + user
		prefix.Reset()
		login := strings.Join(strings.Fields(line[m[0]:m[1]]), " ")
		rest := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line[m[1]:]), "-"))
		r := object{"user": user, "tty": nullable(tty), "hostname": nullable(host), "login": login}
		if o.Raw {
			r["tty"] = tty
			r["hostname"] = host
			if host == "" {
				r["hostname"] = "-"
			}
		}
		if i := strings.LastIndex(rest, "("); i >= 0 && strings.HasSuffix(rest, ")") {
			r["duration"] = strings.TrimSpace(rest[i+1 : len(rest)-1])
			rest = rest[:i]
		}
		if rest == "still running" {
			rest = "running"
		}
		if strings.TrimSpace(rest) != "" {
			r["logout"] = strings.Join(strings.Fields(rest), " ")
			if o.Raw && (r["logout"] == "still logged in" || r["logout"] == "gone - no logout") {
				r["logout"] = strings.ReplaceAll(asText(r["logout"]), " ", "_")
			}
		}
		if d, ok := r["duration"].(string); ok && !o.Raw {
			if days, hms, ok := strings.Cut(d, "+"); ok {
				h, ms, _ := strings.Cut(hms, ":")
				day, _ := strconv.Atoi(days)
				hour, _ := strconv.Atoi(h)
				r["duration"] = strconv.Itoa(day*24+hour) + ":" + ms
			}
		}
		if !o.Raw {
			for _, k := range []string{"login", "logout"} {
				if ts, e := time.ParseInLocation(time.ANSIC, asText(r[k]), o.Location); e == nil {
					r[k+"_epoch"] = ts.Unix()
				}
			}
			if start, ok := r["login_epoch"].(int64); ok {
				if end, ok := r["logout_epoch"].(int64); ok {
					r["duration_seconds"] = end - start
				}
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

var whoStamp = regexp.MustCompile("(?:[0-9]{4}-[0-9]{2}-[0-9]{2}|[A-Z][a-z]{2} +[0-9]+) [0-9]{2}:[0-9]{2}")

func parseWho(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := whoStamp.FindStringIndex(line)
		if m == nil {
			continue
		}
		f := strings.Fields(line[:m[0]])
		if len(f) == 0 {
			continue
		}
		stamp := strings.Join(strings.Fields(line[m[0]:m[1]]), " ")
		r := object{"time": stamp}
		if !o.Raw {
			r["epoch"] = nil
			if ts, e := time.ParseInLocation("2006-01-02 15:04", stamp, o.Location); e == nil {
				r["epoch"] = ts.Unix()
			}
		}
		switch f[0] {
		case "reboot", "system":
			r["event"] = "reboot"
		case "run-level":
			r["event"] = strings.Join(f, " ")
		case "LOGIN":
			r["event"] = "login"
			r["tty"] = f[len(f)-1]
		default:
			if len(f) == 1 {
				// A terminated session has no user.
				r["tty"] = f[0]
			} else {
				r["user"] = f[0]
				r["tty"] = f[len(f)-1]
				if len(f) > 2 {
					if f[1] == "+" || f[1] == "-" || f[1] == "?" {
						r["writeable_tty"] = f[1]
					} else {
						r["process"] = f[1]
					}
				}
			}
		}
		tail := strings.TrimSpace(line[m[1]:])
		if i := strings.Index(tail, "("); i >= 0 && strings.HasSuffix(tail, ")") {
			r["from"] = tail[i+1 : len(tail)-1]
			tail = tail[:i]
		}
		for j, x := range strings.Fields(tail) {
			if x == "." || x == "old" || strings.Contains(x, ":") {
				if r["event"] == nil {
					r["idle"] = x
				}
				continue
			}
			if _, e := strconv.Atoi(x); e == nil {
				r["pid"] = number(x, o.Raw)
				continue
			}
			r["comment"] = strings.Join(strings.Fields(tail)[j:], " ")
			break
		}
		rows = append(rows, r)
	}
	return rows, nil
}
