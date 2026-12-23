package jc

import (
	"context"
	"errors"
	"net/netip"
	"strings"
)

func rules(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var chain map[string]any
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) == 0 || f[0] == "target" {
			continue
		}
		if f[0] == "Chain" && len(f) >= 4 {
			chain = map[string]any{"chain": f[1], "rules": []any{}}
			if f[2] == "(policy" {
				chain["default_policy"] = strings.TrimSuffix(f[3], ")")
			} else {
				chain["references"] = number(strings.TrimPrefix(f[2], "("), o.Raw)
			}
			rows = append(rows, chain)
			continue
		}
		if chain == nil || len(f) < 5 {
			return nil, errors.New("unexpected iptables layout")
		}
		item := map[string]any{"target": f[0], "prot": f[1], "opt": f[2], "source": f[3], "destination": f[4], "options": nullable(strings.Join(f[5:], " "))}
		if !o.Raw && f[2] == "--" {
			item["opt"] = nil
		}
		chain["rules"] = append(chain["rules"].([]any), item)
	}
	return rows, nil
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
	var row map[string]any
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if k, v, ok := strings.Cut(s, ":"); ok {
			if k == "Profile" {
				row = map[string]any{}
				rows = append(rows, row)
			}
			if row != nil && v != "" {
				row[fieldKey(k)] = strings.TrimSpace(v)
			}
			continue
		}
		ports, proto, ok := strings.Cut(s, "/")
		if !ok || row == nil {
			return nil, errors.New("unsupported UFW port format")
		}
		key := proto + "_list"
		list, _ := row[key].([]any)
		for _, port := range strings.Split(ports, ",") {
			list = append(list, number(port, o.Raw))
		}
		row[key] = list
		if !o.Raw {
			row["normalized_"+key] = list
		}
	}
	return rows, nil
}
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
		line, comment, _ := strings.Cut(s, "#")
		f := accountSeparator.Split(strings.TrimSpace(line), 3)
		if len(f) != 3 {
			return nil, errors.New("unexpected UFW status columns")
		}
		action := strings.Fields(f[1])
		if len(action) == 0 {
			return nil, errors.New("missing UFW action")
		}
		rule := map[string]any{"action": action[0], "action_direction": nil, "index": nil, "log": false, "network_protocol": "ipv4", "comment": nullable(strings.TrimSpace(comment))}
		if len(action) > 1 {
			rule["action_direction"] = action[1]
		}
		anyAddress := "0.0.0.0"
		if strings.Contains(line, "(v6)") {
			rule["network_protocol"] = "ipv6"
			anyAddress = "::"
		}
		for side, value := range map[string]string{"to": f[0], "from": f[2]} {
			value = strings.TrimSuffix(value, " (v6)")
			rule[side+"_interface"] = "any"
			rule[side+"_transport"] = "any"
			rule[side+"_service"] = nil
			rule[side+"_ip"] = anyAddress
			rule[side+"_ip_prefix"] = number("0", o.Raw)
			if addr, err := netip.ParsePrefix(value); err == nil {
				rule[side+"_ip"] = addr.Addr().String()
				_, bits, _ := strings.Cut(value, "/")
				rule[side+"_ip_prefix"] = number(bits, o.Raw)
			} else if addr, err := netip.ParseAddr(value); err == nil {
				rule[side+"_ip"] = value
				bits := "32"
				if addr.Is6() {
					bits = "128"
				}
				rule[side+"_ip_prefix"] = number(bits, o.Raw)
			} else if value != "Anywhere" {
				port, transport, ok := strings.Cut(value, "/")
				if ok {
					rule[side+"_transport"] = transport
				}
				rule[side+"_ports"] = []any{number(port, o.Raw)}
				continue
			}
			rule[side+"_port_ranges"] = []any{map[string]any{"start": number("0", o.Raw), "end": number("65535", o.Raw)}}
		}
		rows = append(rows, rule)
	}
	result["rules"] = rows
	return result, nil
}
