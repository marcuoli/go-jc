package jc

import (
	"regexp"
	"strings"
)

var mountHeader = regexp.MustCompile("^[0-9]+ [0-9]+ [0-9]+:[0-9]+ ")
var epollField = regexp.MustCompile("(tfd|events|data|pos|ino|sdev):[ \t]*([^ \t]+)")

// Split variable-length proc records on their structural delimiters. Leave
// the other layouts and explicit variant selections to jsonize.
func procSpecial(s string, raw bool) (any, string) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasPrefix(s, "Linux version "):
		version, tail, _ := strings.Cut(s[14:], " (")
		email, tail, _ := strings.Cut(tail, ") (")
		compiler, build, ok := strings.Cut(tail, ") #")
		if !ok {
			break
		}
		num, flags, _ := strings.Cut(build, " ")
		r := object{"version": version, "email": email, "gcc": compiler, "build": "#" + num, "flags": flags}
		if i := strings.LastIndex(flags, " ("); i >= 0 && strings.HasSuffix(flags, ")") {
			r["date"] = strings.TrimSuffix(flags[i+2:], ")")
			r["flags"] = flags[:i]
		}
		return r, "version"
	case strings.HasPrefix(s, "pos:") && strings.Contains(s, "\ntfd:"):
		r := object{"epoll": []any{}}
		for _, line := range strings.Split(s, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			if k != "tfd" {
				r[k] = number(strings.TrimSpace(v), raw)
				continue
			}
			event := object{}
			for _, m := range epollField.FindAllStringSubmatch(line, -1) {
				event[m[1]] = m[2]
				if m[1] == "tfd" || m[1] == "pos" {
					event[m[1]] = number(m[2], raw)
				}
			}
			r["epoll"] = append(entries(r["epoll"]), event)
		}
		return r, "fdinfo"
	case mountHeader.MatchString(s) && strings.Contains(s, " - "):
		rows := []any{}
		for _, line := range strings.Split(s, "\n") {
			a, b, ok := strings.Cut(line, " - ")
			f, t := strings.Fields(a), strings.Fields(b)
			if !ok || len(f) < 6 || len(t) < 3 {
				continue
			}
			major, minor, _ := strings.Cut(f[2], ":")
			optional := object{}
			for _, item := range f[6:] {
				k, v, ok := strings.Cut(item, ":")
				if !ok {
					v = "0"
				}
				optional[k] = number(v, raw)
			}
			r := object{"mount_id": number(f[0], raw), "parent_id": number(f[1], raw), "maj": number(major, raw), "min": number(minor, raw), "root": f[3], "mount_point": f[4], "mount_options": strings.Split(f[5], ","), "optional_fields": optional, "fs_type": t[0], "mount_source": t[1]}
			options := []string{}
			fields := object{}
			for _, opt := range strings.Split(t[2], ",") {
				if k, v, ok := strings.Cut(opt, "="); ok {
					fields[k] = number(strings.TrimSuffix(v, "k"), raw)
				} else {
					options = append(options, opt)
				}
			}
			r["super_options"] = options
			if len(fields) > 0 {
				r["super_options_fields"] = fields
			}
			rows = append(rows, r)
		}
		return rows, "mountinfo"
	}
	return nil, ""
}
