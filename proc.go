package jc

import (
	"regexp"
	"strconv"
	"strings"
)

var weekday = regexp.MustCompile("\\b(Mon|Tue|Wed|Thu|Fri|Sat|Sun) ")
var mapHeader = regexp.MustCompile("^[a-fA-F0-9]+-[a-fA-F0-9]+ +[r-][w-][x-]")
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
		r := object{"version": version, "email": email, "gcc": strings.TrimSpace(compiler), "build": "#" + num, "flags": flags}
		if i := strings.LastIndex(flags, " ("); i >= 0 && strings.HasSuffix(flags, ")") {
			r["date"] = strings.TrimSuffix(flags[i+2:], ")")
			r["flags"] = flags[:i]
		}
		if loc := weekday.FindStringIndex(flags); loc != nil && r["date"] == nil {
			r["date"] = flags[loc[0]:]
			r["flags"] = strings.TrimSpace(flags[:loc[0]])
			if r["flags"] == "" {
				r["flags"] = nil
			}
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
				if k == "flags" && !raw {
					r[k], _ = strconv.ParseUint(strings.TrimSpace(v), 8, 64)
				}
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
	case strings.HasPrefix(s, "TcpExt:") || strings.HasPrefix(s, "IpExt:"):
		rows := []any{}
		lines := strings.Split(s, "\n")
		var keys []string
		for _, line := range lines {
			values := strings.Fields(line)
			if len(values) > 1 && raidNumber(values[1], false) == nil {
				keys = values
				continue
			}
			if len(keys) == 0 || len(values) != len(keys) {
				continue
			}
			r := object{"type": strings.TrimSuffix(keys[0], ":")}
			for j, k := range keys[1:] {
				r[k] = number(values[j+1], raw)
			}
			rows = append(rows, r)
		}
		return rows, "net-netstat"
	case strings.HasPrefix(s, "pos:") && strings.Contains(s, "\nSqMask:"):
		r := object{}
		section := ""
		for _, line := range strings.Split(s, "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
			v = strings.TrimSpace(v)
			if strings.HasPrefix(line, " ") && section != "" {
				item := object{}
				if section == "poll_list" || section == "cq_overflow_list" {
					v = strings.ReplaceAll(line, "=", ":")
				} else {
					item["index"] = number(k, raw)
				}
				switch section {
				case "user_files":
					item["name"] = v
				case "user_bufs":
					addr, size, _ := strings.Cut(v, "/")
					item["address"] = addr
					item["length"] = number(size, raw)
				default:
					for _, field := range strings.Fields(v) {
						k, v, ok := strings.Cut(strings.TrimSuffix(field, ","), ":")
						if !ok {
							continue
						}
						switch k {
						case "flags", "addr", "rw_flags", "opcode":
							item[k] = v
						default:
							item[k] = number(v, raw)
						}
					}
				}
				r[section] = append(entries(r[section]), item)
				continue
			}
			section = map[string]string{"SQEs": "sqes", "CQEs": "cqes", "UserFiles": "user_files", "UserBufs": "user_bufs", "PollList": "poll_list", "CqOverflowList": "cq_overflow_list"}[k]
			if section != "" {
				r[section] = []any{}
			}
			r[k] = v
			if !raw {
				switch k {
				case "pos", "ino", "mnt_id":
					r[k] = number(v, false)
				case "flags":
					if n, e := strconv.ParseUint(v, 8, 64); e == nil {
						r[k] = n
					}
				}
			}
		}
		return r, "fdinfo"
	case mapHeader.MatchString(s):
		smaps := strings.Contains(s, "\nVmFlags:")
		rows := []any{}
		var row object
		for _, line := range strings.Split(s, "\n") {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			if strings.Contains(f[0], "-") && len(f) >= 5 {
				lo, hi, _ := strings.Cut(f[0], "-")
				maj, min, _ := strings.Cut(f[3], ":")
				perms := []string{}
				for _, ch := range f[1] {
					if label := map[rune]string{'r': "read", 'w': "write", 'x': "execute", 'p': "private", 's': "shared"}[ch]; label != "" {
						perms = append(perms, label)
					}
				}
				row = object{"start": lo, "end": hi, "perms": perms, "offset": f[2], "maj": maj, "min": min, "inode": number(f[4], raw), "pathname": strings.Join(f[5:], " ")}
				if raw {
					row["perms"] = f[1]
					if !smaps {
						row = procFields("_address _perms _offset _dev _inode", f, true)
						row["pathname"] = strings.Join(f[5:], " ")
					}
				}
				if len(f) > 5 {
					// Only the first five fields are whitespace-delimited. A pathname
					// can contain spaces and Unicode separators.
					tail := line
					for _, field := range f[:5] {
						_, tail, _ = strings.Cut(tail, field)
					}
					row["pathname"] = strings.TrimLeft(tail, " \t")
				} else if !smaps {
					delete(row, "pathname")
				}
				rows = append(rows, row)
				continue
			}
			if row == nil {
				continue
			}
			k := strings.TrimSuffix(f[0], ":")
			if raw {
				row[k] = strings.Join(f[1:], " ")
				continue
			}
			row[k] = number(f[1], raw)
			if k == "VmFlags" {
				row[k] = f[1:]
				pretty := []string{}
				for _, flag := range f[1:] {
					v := map[string]string{"nr": "swap space is not reserved for the area", "gd": "stack segment growns down", "pf": "pure PFN range", "io": "memory mapped I/O area", "de": "do not expand area on remapping", "dd": "do not include area into core dump", "ac": "area is accountable", "rd": "readable", "wr": "writeable", "ex": "executable", "sh": "shared", "mr": "may read", "mw": "may write", "me": "may execute", "ms": "may share", "dw": "disabled write to the mapped file", "sd": "soft-dirty flag"}[flag]
					if v == "" {
						v = flag
					}
					pretty = append(pretty, v)
				}
				row[k+"_pretty"] = pretty
			}
		}
		if !smaps {
			return rows, "maps"
		}
		return rows, "smaps"
	case mountHeader.MatchString(s) && strings.Contains(s, " - "):
		rows := []any{}
		for _, line := range strings.Split(s, "\n") {
			a, b, ok := strings.Cut(line, " - ")
			f, t := strings.Split(a, " "), strings.SplitN(b, " ", 3)
			if !ok || len(f) < 6 || len(t) < 2 {
				continue
			}
			if len(t) == 2 {
				t = append(t, "")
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
			if raw {
				r["mount_options"] = f[5]
				r["optional_fields"] = strings.TrimPrefix(a, strings.Join(f[:6], " "))
				if len(f) > 6 {
					r["optional_fields"] = strings.Join(f[6:], " ") + " "
				}
				r["super_options"] = t[2]
				if t[2] == "" {
					r["super_options"] = nil
				}
				rows = append(rows, r)
				continue
			}
			options := []string{}
			fields := object{}
			for _, opt := range mountOptions(t[2]) {
				if opt == "" {
					continue
				}
				if k, v, ok := strings.Cut(opt, "="); ok {
					v = strings.ReplaceAll(strings.Trim(v, "\""), "\\042", "\"")
					n := number(v, raw)
					if len(v) > 1 && strings.ContainsAny(v[len(v)-1:], "kKMG") && raidNumber(v[:len(v)-1], false) != nil {
						n = number(v[:len(v)-1], raw)
					}
					if old, seen := fields[k]; seen {
						if r["super_options_repeated"] == nil {
							r["super_options_repeated"] = object{}
						}
						repeated := obj(r["super_options_repeated"])
						if repeated[k] == nil {
							repeated[k] = []any{old}
						}
						repeated[k] = append(entries(repeated[k]), n)
					}
					fields[k] = n
				} else {
					options = append(options, opt)
				}
			}
			if len(options) > 0 {
				r["super_options"] = options
			}
			if len(fields) > 0 {
				r["super_options_fields"] = fields
			}
			rows = append(rows, r)
		}
		return rows, "mountinfo"
	}
	return nil, ""
}
