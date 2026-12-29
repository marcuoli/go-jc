package jc

import (
	"context"

	"errors"

	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var flowTimes = regexp.MustCompile("\\[(start|stop)=([^\\]]+)\\]")
var flowSummary = regexp.MustCompile("conntrack v[^\\n]+ flow entries have been shown[.]\\r?\\n?")

func conntrack(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	for _, s := range strings.Split(flowSummary.ReplaceAllString(string(b), ""), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		times := flowTimes.FindAllStringSubmatch(s, -1)
		f := strings.Fields(flowTimes.ReplaceAllString(s, ""))
		if len(f) == 0 {
			continue
		}
		row := map[string]any{"event": nil, "event_timestamp": nil, "family": nil, "family_number": nil, "state": nil}
		for _, m := range times {
			row[m[1]] = m[2]
			if !o.Raw {
				if ts, e := time.ParseInLocation(time.ANSIC, m[2], o.Location); e == nil {
					row[m[1]+"_epoch"] = ts.Unix()
				}
			}
		}
		for len(f) > 0 && (f[0] == "]" || strings.HasPrefix(f[0], "[")) {
			if f[0] == "]" {
				f = f[1:]
				continue
			}
			token := strings.Trim(f[0], "[]")
			if strings.Contains(token, ".") {
				row["event_timestamp"] = decimal(token, o.Raw)
			} else {
				row["event"] = token
			}
			f = f[1:]
		}
		if len(f) >= 2 && (f[0] == "ipv4" || f[0] == "ipv6") {
			row["family"] = f[0]
			row["family_number"] = number(f[1], o.Raw)
			f = f[2:]
		}
		if len(f) < 3 {
			continue
		}
		row["protocol"] = f[0]
		row["protocol_number"] = number(f[1], o.Raw)
		row["timeout"] = nil
		if raidNumber(f[2], false) != nil {
			row["timeout"] = number(f[2], o.Raw)
			f = f[1:]
		}
		prefix := "orig_"
		status := []string{}
		for _, token := range f[2:] {
			if strings.HasPrefix(token, "[") {
				status = append(status, strings.Trim(token, "[]"))
				continue
			}
			key, v, ok := strings.Cut(token, "=")
			if !ok {
				row["state"] = token
				continue
			}
			if key == "src" && row["orig_src"] != nil {
				prefix = "reply_"
			}
			switch key {
			case "zone-orig":
				key = "orig_zone"
			case "zone-reply":
				key = "reply_zone"
			case "delta-time":
				key = "delta_time"
			case "srckey", "dstkey":
				if n, e := strconv.ParseUint(v, 0, 64); e == nil && !o.Raw {
					row[prefix+key] = n
					continue
				}
				key = prefix + key
			case "src", "dst", "sport", "dport", "packets", "bytes", "type", "code", "id":
				key = prefix + key
			}
			row[key] = number(v, o.Raw)
		}
		if row["reply_dst"] == nil || row["orig_dst"] == nil || row["orig_sport"] != nil && (row["reply_dport"] == nil || row["reply_sport"] == nil || row["orig_dport"] == nil) {
			continue
		}
		row["status"] = status
		rows = append(rows, row)
	}
	return rows, nil
}

var routeInterface = regexp.MustCompile("^([0-9a-fA-Fx]+) *(?:[.]{3})(?:[0-9a-fA-F ]{23} |(?:([0-9a-fA-F ]{17}) )?[.]+)(.*)$")

func routePrint(ctx context.Context, b []byte, o Options) (any, error) {
	result := map[string]any{"interface_list": []any{}}
	for _, family := range []string{"ipv4_route_table", "ipv6_route_table"} {
		result[family] = map[string]any{"active_routes": []any{}, "persistent_routes": []any{}}
	}
	var routes map[string]any
	section := ""
	ipv6 := false
	var pending []string
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		switch s {
		case "IPv4 Route Table", "IPv6 Route Table":
			ipv6 = strings.HasPrefix(s, "IPv6")
			routes = result[fieldKey(s)].(map[string]any)
			section = ""
			continue
		case "Active Routes:":
			section = "active_routes"
			continue
		case "Persistent Routes:":
			section = "persistent_routes"
			continue
		}
		if m := routeInterface.FindStringSubmatch(s); m != nil {
			n, _ := strconv.ParseInt(m[1], 0, 64)
			desc := m[3]
			if strings.HasPrefix(m[1], "0x") {
				desc = "." + desc
			}
			item := object{"interface_index": n, "mac_address": nullable(strings.ToLower(strings.ReplaceAll(m[2], " ", ":"))), "description": desc}
			if o.Raw {
				item["interface_index"] = m[1]
				item["mac_address"] = m[2]
				if _, tail, ok := strings.Cut(s, "..."); ok && len(tail) >= 24 && tail[23] == ' ' && !strings.Contains(tail[:23], ".") {
					item["mac_address"] = tail[:23]
				}
			}
			result["interface_list"] = append(entries(result["interface_list"]), item)
			continue
		}
		if routes == nil || section == "" {
			continue
		}
		f := strings.Fields(s)
		if len(pending) > 0 {
			f = append(pending, f...)
			pending = nil
		}
		if ipv6 && len(f) == 3 && strings.Contains(f[2], "/") {
			pending = f
			continue
		}
		if len(f) < 4 {
			continue
		}
		row := map[string]any{}
		if ipv6 {
			if _, err := netip.ParsePrefix(f[2]); err != nil {
				continue
			}
			row["interface"] = number(f[0], o.Raw)
			if !o.Raw {
				row["metric_set_to_default"] = false
			}
			row["metric"] = number(f[1], o.Raw)
			row["network_destination"] = f[2]
			row["gateway"] = f[3]
		} else {
			if _, err := netip.ParseAddr(f[0]); err != nil {
				continue
			}
			row["network_destination"] = f[0]
			row["netmask"] = f[1]
			row["gateway"] = f[2]
			if len(f) > 4 {
				row["interface"] = f[3]
			}
			if section == "persistent_routes" {
				rename(row, "network_destination", "network_address")
				rename(row, "gateway", "gateway_address")
			}
			metric := f[len(f)-1]
			row["metric"] = number(metric, o.Raw)
			if !o.Raw {
				row["metric_set_to_default"] = metric == "Default"
				if metric == "Default" {
					row["metric"] = nil
				}
			}
		}
		routes[section] = append(routes[section].([]any), row)
	}
	return result, nil
}
func wireguard(ctx context.Context, b []byte, o Options) (any, error) {
	result := []any{}
	devices := map[string]map[string]any{}
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		if len(f) == 5 {
			row := map[string]any{"device": f[0], "private_key": f[1], "public_key": f[2], "listen_port": number(f[3], false), "fwmark": nil, "peers": []any{}}
			if f[4] != "off" {
				row["fwmark"] = f[4]
				if n, e := strconv.ParseUint(f[4], 0, 64); e == nil {
					row["fwmark"] = n
				}
			}
			if o.Raw {
				row["peers"] = map[string]any{}
			}
			devices[f[0]] = row
			result = append(result, row)
			continue
		}
		row := devices[f[0]]
		if len(f) != 9 || row == nil {
			return nil, errors.New("expected wg show all dump layout")
		}
		peer := map[string]any{"endpoint": f[3], "allowed_ips": strings.Split(f[4], ","), "latest_handshake": number(f[5], false), "transfer_rx": number(f[6], false), "transfer_sx": number(f[7], false), "persistent_keepalive": number(f[8], false)}
		if f[3] == "(none)" {
			peer["endpoint"] = nil
		}
		if f[4] == "(none)" {
			peer["allowed_ips"] = []string{}
		}
		if f[8] == "off" {
			peer["persistent_keepalive"] = -1
		}
		if f[2] != "(none)" {
			peer["preshared_key"] = f[2]
		}
		if o.Raw {
			if peer["endpoint"] == nil {
				delete(peer, "endpoint")
			}
			row["peers"].(map[string]any)[f[1]] = peer
		} else {
			peer["public_key"] = f[1]
			if f[2] == "(none)" {
				peer["preshared_key"] = nil
			}
			row["peers"] = append(row["peers"].([]any), peer)
		}
	}
	return result, nil
}
func vpnStatus(ctx context.Context, b []byte, o Options) (any, error) {

	result := map[string]any{"clients": []any{}, "routing_table": []any{}, "global_stats": map[string]any{}}
	section := ""
	updated := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, " \r\t")
		switch line {
		case "OpenVPN CLIENT LIST":
			section = "clients"
			continue
		case "ROUTING TABLE":
			section = "routing_table"
			continue
		case "GLOBAL STATS":
			section = "global_stats"
			continue
		case "END":
			return result, nil
		case "", "Common Name,Real Address,Bytes Received,Bytes Sent,Connected Since":
			continue
		}
		// OpenVPN permits unquoted commas in the common name.
		f := strings.Split(line, ",")
		if section == "clients" && len(f) == 2 && f[0] == "Updated" {
			updated = f[1]
			continue
		}
		if section == "clients" && len(f) > 5 {
			f = append([]string{strings.Join(f[:len(f)-4], ",")}, f[len(f)-4:]...)
		}
		if section == "routing_table" {
			if strings.HasPrefix(line, "Virtual Address,Common Name,") {
				continue
			}
			if len(f) > 4 {
				f = []string{f[0], strings.Join(f[1:len(f)-2], ","), f[len(f)-2], f[len(f)-1]}
			}
		}
		row := object{}
		switch {
		case section == "clients" && len(f) == 5:
			row["common_name"] = f[0]
			row["real_address"] = f[1]
			row["bytes_received"] = number(f[2], o.Raw)
			row["bytes_sent"] = number(f[3], o.Raw)
			row["connected_since"] = f[4]
			row["updated"] = updated
		case section == "routing_table" && len(f) == 4:
			row["virtual_address"] = strings.TrimSuffix(f[0], "C")
			row["common_name"] = f[1]
			row["real_address"] = f[2]
			row["last_reference"] = f[3]
		case section == "global_stats" && len(f) == 2:
			key := fieldKey(f[0])
			if f[0] == "Max bcast/mcast queue length" {
				key = "max_bcast_mcast_queue_len"
			}
			result[section].(map[string]any)[key] = number(f[1], o.Raw)
			continue
		default:
			return nil, errors.New("unsupported OpenVPN status record")
		}
		if !o.Raw {
			for _, k := range []string{"real_address", "virtual_address"} {
				if s, ok := row[k].(string); ok {
					row[k+"_port"] = nil
					row[k+"_prefix"] = nil
					if h, p, e := net.SplitHostPort(s); e == nil {
						row[k] = h
						row[k+"_port"] = number(p, false)
					}
					if a, e := netip.ParsePrefix(s); e == nil {
						row[k] = a.Addr().String()
						row[k+"_prefix"] = a.Bits()
					}
				}
			}
			for _, k := range []string{"connected_since", "updated", "last_reference"} {
				if s, ok := row[k].(string); ok {
					if t, e := time.ParseInLocation(time.ANSIC, s, o.Location); e == nil {
						row[k+"_epoch"] = t.Unix()
					}
				}
			}
		}
		result[section] = append(result[section].([]any), row)
	}
	return result, nil
}
