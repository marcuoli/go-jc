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
func nft(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var item, chain map[string]any
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := strings.TrimSpace(s)
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case f[0] == "table" && len(f) >= 3:
			item = map[string]any{"family": f[1], "name": f[2], "handle": nil, "comment": nil, "flags": []string{}, "chains": []any{}, "sets": []any{}, "maps": []any{}}
			rows = append(rows, item)
		case f[0] == "chain" && len(f) >= 2 && item != nil:
			chain = map[string]any{"name": f[1], "handle": nil, "type": nil, "hook": nil, "devices": []any{}, "priority": nil, "policy": nil, "comment": nil, "rules": []any{}}
			item["chains"] = append(item["chains"].([]any), chain)
		case line == "}":
			if chain != nil {
				chain = nil
			} else {
				item = nil
			}
		case chain == nil:
			return nil, errors.New("unsupported nftables object")
		case f[0] == "type" || f[0] == "policy":
			for i := 0; i+1 < len(f); i += 2 {
				chain[f[i]] = number(strings.TrimSuffix(f[i+1], ";"), o.Raw)
			}
		default:
			rule := map[string]any{"rule": line, "handle": nil, "counter_packets": nil, "counter_bytes": nil}
			chain["rules"] = append(chain["rules"].([]any), rule)
		}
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
				if part == "any" {
					part = "0:65535"
				}
				a, z, rng := strings.Cut(part, ":")
				key := p + "_list"
				val := number(a, o.Raw)
				if rng {
					key = p + "_ranges"
					val = object{"start": number(a, o.Raw), "end": number(z, o.Raw)}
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
