package jc

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

func parseARP(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	table := false
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) < 2 || f[0] == "Entries:" {
			continue
		}
		if f[0] == "Address" && f[1] == "HWtype" {
			table = true
			continue
		}
		if table && len(f) >= 3 {
			r := object{"address": f[0], "hwtype": nil, "hwaddress": nil, "flags_mask": nil, "iface": f[len(f)-1]}
			if len(f) >= 5 {
				r["hwtype"], r["hwaddress"], r["flags_mask"] = f[1], f[2], f[3]
			}
			rows = append(rows, r)
			continue
		}
		if len(f) < 4 || f[2] != "at" {
			continue
		}
		r := object{"name": f[0], "address": strings.Trim(f[1], "()"), "hwtype": nil, "hwaddress": nil}
		if f[0] == "?" && !o.Raw {
			r["name"] = nil
		}
		if strings.Contains(f[3], ":") {
			r["hwaddress"] = f[3]
		}
		for i := 3; i < len(f); i++ {
			switch v := f[i]; {
			case v == "on" && i+1 < len(f):
				i++
				r["iface"] = f[i]
			case strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]"):
				r["hwtype"] = strings.Trim(v, "[]")
				if r["iface"] != nil && r["permanent"] == nil {
					r["permanent"] = false
				}
			case v == "permanent" || v == "PERM":
				r["permanent"] = true
			case v == "expires" && i+2 < len(f):
				r["expires"] = number(f[i+2], o.Raw)
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}

func parseRoute(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var interfaces []any
	mode := ""
	var wrapped object
	var cols []string
	for _, line := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		s := strings.TrimSpace(line)
		switch s {
		case "Interface List":
			mode = "interfaces"
			continue
		case "IPv4 Route Table":
			mode = "v4"
			rows = append(rows, object{"interfaces": interfaces})
			continue
		case "IPv6 Route Table":
			mode = "v6"
			continue
		case "Persistent Routes:":
			mode = "persistent"
			continue
		}
		if mode != "" {
			if wrapped != nil && len(f) > 0 {
				wrapped["gateway"] = f[0]
				wrapped = nil
				continue
			}
			if mode == "interfaces" {
				if id, tail, ok := strings.Cut(s, "..."); ok {
					mac, name, _ := strings.Cut(tail, "...")
					if o.Raw && mac == "" && len(tail) >= 17 {
						mac = tail[:17]
					}
					if !o.Raw {
						mac = strings.Join(strings.Fields(mac), ":")
					}
					interfaces = append(interfaces, object{"id": id, "mac": strings.TrimSpace(mac), "name": strings.TrimLeft(name, ".")})
				}
			} else if len(f) > 0 && f[0][0] >= '0' && f[0][0] <= '9' {
				if mode == "v4" && len(f) == 5 {
					rows = append(rows, object{"destination": f[0], "genmask": f[1], "gateway": f[2], "iface": f[3], "metric": number(f[4], o.Raw)})
				}
				if mode == "persistent" && len(f) == 4 {
					rows = append(rows, object{"destination": f[0], "genmask": f[1], "gateway": f[2], "metric": number(f[3], o.Raw)})
				}
				if mode == "v6" && len(f) == 3 {
					wrapped = object{"iface": f[0], "metric": number(f[1], o.Raw), "destination": f[2]}
					rows = append(rows, wrapped)
				}
				if mode == "v6" && len(f) >= 4 {
					rows = append(rows, object{"iface": f[0], "metric": number(f[1], o.Raw), "destination": f[2], "gateway": f[3]})
				}
			}
			continue
		}
		if len(f) == 0 && len(cols) > 0 {
			rows = append(rows, object{})
		}
		if len(f) < 2 {
			continue
		}
		if f[0] == "Destination" && (f[1] == "Gateway" || f[1] == "Next") {
			cols = strings.Fields(strings.ToLower(strings.Replace(strings.Join(f, " "), "Next Hop", "next_hop", 1)))
			continue
		}
		if len(cols) == 0 || len(cols) != len(f) {
			continue
		}
		row := object{}
		for i, k := range cols {
			switch k {
			case "met":
				k = "metric"
			case "if":
				k = "iface"
			case "flag":
				k = "flags"
			}
			v := f[i]
			row[k] = v
			switch k {
			case "flags":
				if !o.Raw {
					pretty := []string{}
					for _, c := range v {
						if c == '!' {
							pretty = append(pretty, "REJECT")
						} else if flag := routeCodes[c]; flag != "" {
							pretty = append(pretty, flag)
						}
					}
					row["flags_pretty"] = pretty
				}
			case "metric", "ref", "use", "mss", "window", "irtt":
				row[k] = number(v, o.Raw)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

var blkStart = regexp.MustCompile(": +[A-Z0-9_]+=")
var blkField = regexp.MustCompile("(?:^| +)([A-Za-z0-9_]+)=")

func parseBlkid(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	row := object{}
	flush := func() {
		if len(row) > 0 {
			rows = append(rows, row)
			row = object{}
		}
	}
	set := func(k, v string) {
		key := strings.ToLower(k)
		if key == "devname" && !o.Raw {
			key = "device"
		}
		row[key] = v
		if strings.HasSuffix(key, "_size") && key != "block_size" || strings.HasSuffix(key, "part_entry_number") || strings.HasSuffix(key, "part_entry_offset") {
			row[key] = number(v, o.Raw)
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			flush()
			continue
		}
		if matches := blkStart.FindAllStringIndex(s, -1); len(matches) > 0 {
			m := matches[len(matches)-1]
			for _, candidate := range matches {
				if candidate[1] < len(s) && s[candidate[1]] == '"' && strings.Count(s[:candidate[0]], "\"")%2 == 0 {
					m = candidate
				}
			}
			flush()
			row["device"] = s[:m[0]]
			tail := strings.TrimSpace(s[m[0]+1:])
			for len(tail) > 0 {
				match := blkField.FindStringSubmatchIndex(tail)
				if match == nil {
					break
				}
				key := tail[match[2]:match[3]]
				tail = tail[match[1]:]
				end := len(tail)
				if len(tail) > 1 && (tail[0] == '"' || tail[0] == '\'') {
					for j := 1; j < len(tail); j++ {
						if tail[j] == tail[0] && (j+1 == len(tail) || tail[j+1] == ' ') && (tail[j-1] != '\\' || j > 1 && tail[j-2] == '^') {
							end = j + 1
							break
						}
					}
				} else if i := strings.IndexByte(tail, ' '); i >= 0 {
					end = i
				}
				v := tail[:end]
				if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
					v = strings.ReplaceAll(v[1:len(v)-1], "\\\"", "\"")
					v = strings.ReplaceAll(v, "\\\\", "\\")
				}
				set(key, v)
				tail = strings.TrimSpace(tail[end:])
			}
			flush()
		} else if key, val, ok := strings.Cut(s, "="); ok {
			if _, exists := row[strings.ToLower(key)]; exists || key == "DEVNAME" && row["device"] != nil {
				flush()
			}
			if key != "DEVNAME" && !strings.HasPrefix(key, "ID_") {
				val = exportEscape.ReplaceAllString(val, "$1$2")
			}
			set(key, val)
		}
	}
	flush()
	return rows, nil
}

var exportEscape = regexp.MustCompile(`\\([ "'$<>\\])` + "|\\\\(`)")

func mountOptions(s string) []string {
	var parts []string
	start := 0
	quoted, escape := false, false
	for i, c := range s {
		if escape {
			escape = false
			continue
		}
		switch c {
		case '\\':
			escape = true
		case '"':
			if quoted || i > 0 && s[i-1] == '=' {
				quoted = !quoted
			}
		case ',':
			if !quoted {
				parts = append(parts, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	return append(parts, strings.TrimSpace(s[start:]))
}

func parseMount(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	aix := false
	var pending strings.Builder
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if len(rows) == 0 && strings.HasPrefix(s, "node ") && strings.Contains(s, "mounted over") {
			aix = true
			continue
		}
		r := object{}
		if aix {
			f := strings.Fields(s)
			if len(f) < 7 || strings.HasPrefix(s, "---") {
				continue
			}
			if !strings.HasPrefix(line, " ") && len(f) >= 8 {
				f = f[1:]
			}
			n := len(f)
			r["filesystem"], r["mount_point"], r["type"], r["options"] = f[0], strings.Join(f[1:n-5], " "), f[n-5], mountOptions(f[n-1])
			// AIX aligns mounted and mounted-over fields, both of which can contain spaces.
			if len(line) > 26 && line[25] == ' ' && line[26] == '/' {
				r["filesystem"] = strings.TrimSpace(line[9:26])
				if tail := strings.Fields(line[26:]); len(tail) > 5 {
					r["mount_point"] = strings.Join(tail[:len(tail)-5], " ")
				}
			}
		} else {
			if !strings.HasSuffix(s, ")") {
				if end := strings.LastIndex(s, ")"); end >= 0 {
					if strings.HasSuffix(s, "]") {
						if start := strings.Index(s, " type "); start >= 0 {
							if j := strings.Index(s[start:], ") ["); j >= 0 {
								end = start + j
							}
						}
					}
					s = s[:end+1]
				}
			}
			i := strings.LastIndex(s, " (")
			if i < 0 || !strings.HasSuffix(s, ")") || !strings.Contains(s[:i], " on ") {
				pending.WriteString(s)
				pending.WriteByte('\n')
				continue
			}
			r["options"] = mountOptions(s[i+2 : len(s)-1])
			left := s[:i]
			if j := strings.LastIndex(left, " type "); j >= 0 && !strings.Contains(left[j+6:], " ") {
				r["type"] = left[j+6:]
				left = left[:j]
			}
			source, target, _ := strings.Cut(left, " on ")
			r["filesystem"] = pending.String() + source
			pending.Reset()
			r["mount_point"] = target
		}
		rows = append(rows, r)
	}
	if pending.Len() > 0 {
		return nil, fmt.Errorf("incomplete mount after %d records", len(rows))
	}
	return rows, nil
}
