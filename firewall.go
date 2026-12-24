package jc

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func rules(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var chain map[string]any
	var keys []string
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "Chain" && len(f) >= 4 && strings.HasPrefix(f[2], "(") {
			chain = map[string]any{"chain": f[1], "rules": []any{}}
			keys = nil
			if f[2] == "(policy" && (len(f) == 4 || len(f) == 8) {
				if len(f) == 8 {
					chain["default_packets"] = counterValue(f[4], o.Raw)
					chain["default_bytes"] = counterValue(f[6], o.Raw)
				}
				chain["default_policy"] = strings.TrimSuffix(f[3], ")")
			}
			rows = append(rows, chain)
			continue
		}
		if chain == nil {
			return nil, errors.New("missing chain")
		}
		if keys == nil && f[len(f)-1] == "destination" && slices.Contains(f, "target") {
			keys = f
			continue
		}
		if keys == nil {
			keys = strings.Fields("target prot opt source destination")
		}
		idx := slices.Index(keys, "target")
		if idx >= 0 && len(f) > idx+1 && (f[idx+1] == "--" || len(f) == len(keys)-1) {
			f = slices.Insert(f, idx, "")
		}
		if len(f) < len(keys) {
			return nil, errors.New("short iptables rule")
		}
		item := object{}
		for i, k := range keys {
			item[k] = f[i]
			switch k {
			case "num", "bytes", "pkts":
				item[k] = counterValue(f[i], o.Raw)
			case "opt", "target":
				if !o.Raw && (f[i] == "" || f[i] == "--") {
					item[k] = nil
				}
			}
		}
		if len(f) > len(keys) {
			tail := line
			for _, v := range f[:len(keys)] {
				_, tail, _ = strings.Cut(tail, v)
			}
			item["options"] = strings.TrimLeft(tail, " \t")
		}
		chain["rules"] = append(chain["rules"].([]any), item)
	}
	return rows, nil
}
func counterValue(v string, raw bool) any {
	if raw {
		return v
	}
	return scaledDF(v, 1000)
}

var nftCounter = regexp.MustCompile("counter packets ([0-9]+) bytes ([0-9]+)")
var nftHandle = regexp.MustCompile(" # handle ([0-9]+)$")

// Join wrapped element lists and anonymous chains, preserving line breaks in
// quoted strings. Only braces outside quoted text affect nesting.
func nft(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var table, block object
	var pending strings.Builder
	depth := 0
	quoted := false
	kind := ""
	for _, physical := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(physical)
		if !quoted && (s == "" || strings.HasPrefix(s, "#")) {
			continue
		}
		if pending.Len() > 0 {
			if quoted {
				pending.WriteByte('\n')
			} else {
				pending.WriteByte(' ')
			}
		}
		pending.WriteString(s)
		for i := 0; i < len(s); i++ {
			if quoted && s[i] == '\\' {
				i++
				continue
			}
			if s[i] == '"' {
				quoted = !quoted
				continue
			}
			if quoted {
				continue
			}
			if s[i] == '#' {
				break
			}
			if s[i] == '{' {
				depth++
			}
			if s[i] == '}' {
				depth--
			}
		}
		if quoted || block != nil && depth > 0 {
			continue
		}
		line := pending.String()
		pending.Reset()
		depth = 0
		var handle any
		if m := nftHandle.FindStringSubmatch(line); m != nil {
			handle = number(m[1], o.Raw)
			line = strings.TrimSuffix(line, m[0])
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if line == "}" {
			if block != nil {
				block = nil
				kind = ""
			} else {
				table = nil
			}
			continue
		}
		if f[0] == "table" && len(f) >= 3 {
			table = object{"family": f[1], "name": f[2], "handle": handle, "comment": nil, "flags": []string{}, "chains": []any{}, "sets": []any{}, "maps": []any{}}
			rows = append(rows, table)
			block = nil
			kind = ""
			continue
		}
		if table == nil {
			continue
		}
		key, v, _ := strings.Cut(line, " ")
		v = strings.TrimSuffix(v, ";")
		if block == nil && len(f) >= 3 && f[2] == "{" {
			kind = key
			switch kind {
			case "chain":
				block = object{"name": f[1], "handle": handle, "type": nil, "hook": nil, "devices": []string{}, "priority": nil, "policy": nil, "comment": nil, "rules": []any{}}
			case "set", "map":
				block = object{"name": f[1], "handle": handle, "type": nil, "flags": []string{}, "timeout": nil, "gc_interval": nil, "size": nil, "policy": nil, "auto_merge": false, "counter": false, "comment": nil, "elements": []string{}}
				if kind == "map" {
					block["value_type"] = nil
				}
			default:
				block = object{}
				kind = "skip"
				continue
			}
			table[kind+"s"] = append(entries(table[kind+"s"]), block)
			continue
		}
		target := block
		if target == nil {
			target = table
		}
		if key == "comment" {
			target[key] = strings.Trim(v, "\"")
			continue
		}
		if key == "flags" {
			target[key] = strings.Fields(strings.ReplaceAll(v, ",", " "))
			continue
		}
		if block == nil || kind == "skip" {
			continue
		}
		if kind != "chain" {
			switch key {
			case "type", "typeof":
				t, value, ok := strings.Cut(v, " : ")
				block["type"] = t
				if ok {
					block["value_type"] = value
				}
			case "size", "timeout", "gc-interval", "policy":
				block[fieldKey(key)] = number(v, o.Raw)
			case "counter", "auto-merge":
				block[fieldKey(key)] = true
			case "elements":
				parts := []string{}
				for _, part := range strings.Split(strings.Trim(v, "= {}"), ",") {
					if x := strings.TrimSpace(part); x != "" {
						parts = append(parts, x)
					}
				}
				block[key] = parts
			}
			continue
		}
		if key == "type" || key == "policy" {
			for _, stmt := range strings.Split(line, ";") {
				tokens := strings.Fields(stmt)
				for len(tokens) >= 2 {
					label := tokens[0]
					value := tokens[1]
					tokens = tokens[2:]
					switch label {
					case "device":
						block["devices"] = []string{strings.Trim(value, "\"")}
					case "devices":
						devices := []string{}
						for len(tokens) > 0 {
							d := tokens[0]
							tokens = tokens[1:]
							if d == "}" {
								break
							}
							if d != "{" {
								devices = append(devices, strings.Trim(d, "\", "))
							}
						}
						block["devices"] = devices
					case "priority":
						block[label] = strings.Join(append([]string{value}, tokens...), " ")
						tokens = nil
					default:
						block[label] = value
					}
				}
			}
			continue
		}
		rule := object{"rule": line, "handle": handle, "counter_packets": nil, "counter_bytes": nil}
		for _, m := range nftCounter.FindAllStringSubmatch(line, -1) {
			rule["counter_packets"] = number(m[1], o.Raw)
			rule["counter_bytes"] = number(m[2], o.Raw)
		}
		block["rules"] = append(entries(block["rules"]), rule)
	}
	return rows, nil
}

func ufwProfile(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	ports := false
	field := "description"
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" || s == "--" {
			continue
		}
		k, v, _ := strings.Cut(s, ":")
		v = strings.TrimSpace(v)
		if k == "Profile" {
			row = object{"profile": v}
			rows = append(rows, row)
			ports = false
			continue
		}
		if row == nil {
			continue
		}
		switch k {
		case "Title", "Description":
			field = strings.ToLower(k)
			row[field] = v
			continue
		case "Port", "Ports":
			ports = true
			s = v
			if s == "" {
				continue
			}
		}
		if !ports {
			row[field] = strings.TrimSpace(asText(row[field]) + " " + s)
			continue
		}
		list, proto, _ := strings.Cut(s, "/")
		for _, p := range []string{"tcp", "udp"} {
			if proto != "" && proto != p {
				continue
			}
			parts := strings.Split(list, ",")
			if slices.Contains(parts, "any") {
				parts = append([]string{"any"}, slices.DeleteFunc(parts, func(s string) bool { return s == "any" })...)
			}
			for _, part := range parts {
				anyPort := part == "any"
				if anyPort {
					part = "0:65535"
				}
				a, z, rng := strings.Cut(part, ":")
				key := p + "_list"
				val := number(a, o.Raw)
				if rng {
					key = p + "_ranges"
					val = object{"start": number(a, o.Raw && !anyPort), "end": number(z, o.Raw && !anyPort)}
				}
				row[key] = append(entries(row[key]), val)
			}
		}
	}
	if !o.Raw {
		for _, v := range rows {
			for _, p := range []string{"tcp", "udp"} {
				normalizePorts(obj(v), p)
			}
		}
	}
	return rows, nil
}

func normalizePorts(r object, p string) {
	type interval struct{ lo, hi int }
	var ranges []interval
	for _, v := range entries(r[p+"_ranges"]) {
		a, e := strconv.Atoi(asText(obj(v)["start"]))
		z, f := strconv.Atoi(asText(obj(v)["end"]))
		if e == nil && f == nil && a >= 0 && a <= z {
			ranges = append(ranges, interval{a, z})
		}
	}
	slices.SortStableFunc(ranges, func(a, b interval) int { return a.lo - b.lo })

	merged := ranges[:0]
	for _, v := range ranges {
		if i := len(merged) - 1; i >= 0 && merged[i].hi >= v.lo {
			merged[i].hi = max(merged[i].hi, v.hi)
		} else {
			merged = append(merged, v)
		}
	}
	key := "normalized_" + p
	for _, v := range merged {
		if v.hi > 65535 {
			continue
		}
		r[key+"_ranges"] = append(entries(r[key+"_ranges"]), object{"start": v.lo, "end": v.hi})
	}
	ports := []int{}
	for _, v := range entries(r[p+"_list"]) {
		if n, e := strconv.Atoi(asText(v)); e == nil {
			ports = append(ports, n)
		}
	}
	slices.Sort(ports)
	var list []int
	for _, n := range slices.Compact(ports) {
		for len(merged) > 0 && merged[0].hi < n {
			merged = merged[1:]
		}
		if len(merged) == 0 || merged[0].lo > n {
			list = append(list, n)
		}
	}
	if len(list) > 0 {
		r[key+"_list"] = list
	}
}

var ufwColumns = regexp.MustCompile("^(.+?) +(ALLOW|DENY|REJECT|LIMIT)(?: +(IN|OUT|FWD))? +(.+)$")

func ufw(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	result := map[string]any{}
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "Status:") {
			result["status"] = strings.TrimSpace(s[7:])
			continue
		}
		if s == "" || strings.HasPrefix(s, "To ") || strings.HasPrefix(s, "--") {
			continue
		}
		if k, v, ok := strings.Cut(s, ": "); ok && (k == "Default" || k == "New profiles" || k == "Logging") {
			if k == "Logging" {
				if state, level, ok := strings.Cut(v, " ("); ok {
					result["logging_level"] = strings.TrimSuffix(level, ")")
					v = state
				}
			}
			result[fieldKey(k)] = v
			continue
		}
		line, comment, _ := strings.Cut(s, "#")
		var index any
		if strings.HasPrefix(line, "[") {
			idx, rest, _ := strings.Cut(line, "]")
			index = number(strings.TrimSpace(idx[1:]), o.Raw)
			line = rest
		}
		line = strings.TrimSpace(line)
		logging := strings.HasSuffix(line, "(log)") || strings.HasSuffix(line, "(log-all)")
		line = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(line, "(log)"), "(log-all)"))
		f := ufwColumns.FindStringSubmatch(line)
		if f == nil {
			return nil, errors.New("unexpected UFW status columns")
		}
		rule := object{"action": f[2], "action_direction": nullable(f[3]), "index": index, "log": logging, "network_protocol": "ipv4", "comment": nullable(strings.TrimSpace(comment))}
		anyAddress := "0.0.0.0"
		if strings.Contains(line, "(v6)") {
			rule["network_protocol"] = "ipv6"
			anyAddress = "::"
		}
		for side, value := range map[string]string{"to": f[1], "from": f[4]} {
			value = strings.TrimSpace(strings.ReplaceAll(value, "(v6)", ""))
			rule[side+"_interface"] = "any"
			rule[side+"_transport"] = "any"
			rule[side+"_service"] = nil
			rule[side+"_ip"] = anyAddress
			rule[side+"_ip_prefix"] = number("0", o.Raw)
			if base, iface, ok := strings.Cut(value, " on "); ok {
				value = strings.TrimSpace(base)
				rule[side+"_interface"] = iface
			}
			if i := strings.LastIndex(value, "/"); i >= 0 {
				proto := value[i+1:]
				if _, err := strconv.Atoi(proto); err != nil && !strings.Contains(proto, " ") {
					rule[side+"_transport"] = proto
					value = value[:i]
				}
			}
			host, ports, _ := strings.Cut(value, " ")
			if addr, err := netip.ParsePrefix(host); err == nil {
				rule[side+"_ip"] = addr.Addr().String()
				_, bits, _ := strings.Cut(host, "/")
				rule[side+"_ip_prefix"] = number(bits, o.Raw)
			} else if addr, err := netip.ParseAddr(host); err == nil {
				rule[side+"_ip"] = host
				bits := "32"
				if addr.Is6() {
					bits = "128"
				}
				rule[side+"_ip_prefix"] = number(bits, o.Raw)
			} else if host != "Anywhere" {
				if strings.Trim(value, "0123456789,:") != "" {
					rule[side+"_service"] = value
					rule[side+"_transport"] = nil
					continue
				}
				ports = value
			}
			if strings.Trim(ports, "0123456789,:") != "" {
				rule[side+"_service"] = ports
				rule[side+"_transport"] = nil
				continue
			}
			if ports != "" {
				for _, part := range strings.Split(ports, ",") {
					if lo, hi, ok := strings.Cut(part, ":"); ok {
						k := side + "_port_ranges"
						rule[k] = append(entries(rule[k]), object{"start": number(lo, o.Raw), "end": number(hi, o.Raw)})
					} else {
						k := side + "_ports"
						rule[k] = append(entries(rule[k]), number(part, o.Raw))
					}
				}
				continue
			}
			if rule[side+"_transport"] != "any" {
				delete(rule, side+"_service")
				continue
			}
			rule[side+"_port_ranges"] = []any{map[string]any{"start": number("0", o.Raw), "end": number("65535", o.Raw)}}
		}
		rows = append(rows, rule)
	}
	result["rules"] = rows
	return result, nil
}
