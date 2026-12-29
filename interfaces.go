package jc

import (
	"context"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"
)

func fieldsWithDefaults(nulls, lists string) object {
	r := object{}
	for _, k := range strings.Fields(nulls) {
		r[k] = nil
	}
	for _, k := range strings.Fields(lists) {
		r[k] = []any{}
	}
	return r
}

func interfaceFlags(s string, raw bool) any {
	if s == "" {
		return nil
	}
	if raw {
		return s
	}
	return strings.Split(s, ",")
}

func ifMask(s string, raw bool) any {
	if raw {
		return nullable(s)
	}
	if strings.HasPrefix(s, "0x") {
		n, e := strconv.ParseUint(s[2:], 16, 32)
		if e == nil {
			return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)).String()
		}
	}
	if bits, e := strconv.Atoi(s); e == nil && bits >= 0 && bits <= 32 {
		return net.IP(net.CIDRMask(bits, 32)).String()
	}
	return nullable(s)
}

func interfaceAddress(row object, fields []string, bsd, raw bool) {
	v6 := fields[0] == "inet6"
	s := strings.TrimPrefix(fields[1], "addr:")
	if s == "" && len(fields) > 2 {
		s = fields[2]
	}
	ip, mask, _ := strings.Cut(s, "/")
	ip, zone, _ := strings.Cut(ip, "%")
	addr := object{"address": ip}
	family := "ipv4"
	if v6 {
		family = "ipv6"
	}
	for i, f := range fields {
		key, val, has := strings.Cut(f, ":")
		if !has && i+1 < len(fields) {
			val = fields[i+1]
		}
		switch key {
		case "netmask", "Mask", "prefixlen":
			mask = val
		case "broadcast", "Bcast":
			addr["broadcast"] = val
		case "scopeid", "Scope":
			scope, kind, _ := strings.Cut(val, "<")
			addr["scope"] = scope
			if kind != "" {
				addr["type"] = strings.TrimSuffix(kind, ">")
			}
		}
	}
	if v6 {
		if bsd {
			addr["scope_id"] = nullable(zone)
			if _, ok := addr["scope"]; !ok {
				addr["scope"] = nil
			}
			row["ipv6_scope_id"] = addr["scope_id"]
		}
		if mask != "" {
			addr["mask"] = number(mask, raw)
		}
		row["ipv6_scope"], row["ipv6_type"] = addr["scope"], addr["type"]
	} else {
		addr["mask"] = ifMask(mask, raw)
		if _, ok := addr["broadcast"]; !ok {
			addr["broadcast"] = nil
		}
		row["ipv4_bcast"] = addr["broadcast"]
	}
	list, _ := row[family].([]any)
	row[family] = append(list, addr)
	row[family+"_addr"], row[family+"_mask"] = ip, addr["mask"]
}

func unixInterfaces(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	bsd, legacy := false, false
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		if len(f) > 1 && (strings.HasPrefix(f[1], "flags=") || f[1] == "Link") {
			row = fieldsWithDefaults("flags state mtu type mac_addr ipv4_addr ipv4_mask ipv4_bcast ipv6_addr ipv6_mask ipv6_scope ipv6_type metric rx_packets rx_errors rx_dropped rx_overruns rx_frame tx_packets tx_errors tx_dropped tx_overruns tx_carrier tx_collisions rx_bytes tx_bytes", "")
			row["name"] = strings.TrimSuffix(f[0], ":")
			rows = append(rows, row)
			legacy = f[1] == "Link"
			bsd = !legacy && !strings.Contains(s, ">  mtu")
			if legacy {
				_, rest, _ := strings.Cut(s, "encap:")
				kind, mac, _ := strings.Cut(rest, "HWaddr")
				row["type"], row["mac_addr"] = nullable(strings.TrimSpace(kind)), nullable(strings.TrimSpace(mac))
				continue
			}
			flags, state, _ := strings.Cut(strings.TrimPrefix(f[1], "flags="), "<")
			row["flags"] = number(flags, o.Raw)
			if bsd && !o.Raw {
				if n, e := strconv.ParseUint(flags, 16, 64); e == nil {
					row["flags"] = n
				}
			}
			row["state"] = interfaceFlags(strings.TrimSuffix(state, ">"), o.Raw)
			for i, k := range f {
				if (k == "metric" || k == "mtu") && i+1 < len(f) {
					row[k] = number(f[i+1], o.Raw)
				}
			}
			continue
		}
		if row == nil {
			return nil, errors.New("unsupported ifconfig layout")
		}
		if f[0] == "hwaddr" && len(f) > 1 {
			row["hw_address"] = f[1]
			_, tail, found := strings.Cut(s, "media: ")
			if !found {
				row["media"], row["media_flags"] = nil, nil
				continue
			}
			s = "media: " + tail
			f = strings.Fields(s)
		}
		switch {
		case (f[0] == "inet" || f[0] == "inet6") && len(f) > 1:
			interfaceAddress(row, f, bsd, o.Raw)
		case f[0] == "ether" || f[0] == "lladdr" || f[0] == "loop" || f[0] == "unspec":
			if (f[0] == "ether" || f[0] == "lladdr") && len(f) > 1 {
				row["mac_addr"] = f[1]
			}
			if _, typ, ok := strings.Cut(s, "("); ok {
				row["type"] = strings.TrimSuffix(typ, ")")
			}
		case strings.Contains(s, "MTU:"):
			state, _, _ := strings.Cut(s, " MTU:")
			row["state"] = interfaceFlags(strings.TrimSpace(state)+" ", o.Raw)
			for _, v := range f {
				if k, val, ok := strings.Cut(v, ":"); ok {
					row[strings.ToLower(k)] = number(val, o.Raw)
				}
			}
		case strings.HasPrefix(s, "collisions:"):
			row["tx_collisions"] = number(strings.TrimPrefix(f[0], "collisions:"), o.Raw)
		case f[0] == "RX" || f[0] == "TX":
			dir := ""
			for i := 0; i < len(f); i++ {
				if f[i] == "RX" || f[i] == "TX" {
					dir = strings.ToLower(f[i])
					continue
				}
				k, v, has := strings.Cut(f[i], ":")
				switch k {
				case "packets", "bytes", "errors", "dropped", "overruns", "frame", "carrier", "collisions":
				default:
					continue
				}
				if !has && i+1 < len(f) {
					i++
					v = f[i]
				}
				row[dir+"_"+k] = number(v, o.Raw)
			}
		case strings.HasPrefix(s, "options=") || strings.HasPrefix(s, "nd6 options="):
			_, opt, _ := strings.Cut(s, "=")
			code, flags, _ := strings.Cut(opt, "<")
			key := "options_flags"
			if f[0] == "nd6" {
				key = "nd6_flags"
				row["nd6_options"] = code
				if !o.Raw {
					if n, e := strconv.ParseUint(code, 16, 64); e == nil {
						row["nd6_options"] = n
					}
				}
			} else {
				row["options"] = code
			}
			row[key] = interfaceFlags(strings.TrimSuffix(flags, ">"), o.Raw)
		case f[0] == "media:":
			media, flags, ok := strings.Cut(strings.TrimPrefix(s, "media: "), "<")
			if media == "" {
				continue
			}
			row["media"] = strings.TrimSuffix(media, " ")
			if ok {
				row["media_flags"] = interfaceFlags(strings.TrimRight(flags, ">)"), o.Raw)
			}
		case f[0] == "status:" || f[0] == "plugged:":
			key, val, _ := strings.Cut(s, ": ")
			row[key] = val
		case f[0] == "vendor:":
			row["vendor"], s, _ = strings.Cut(strings.TrimPrefix(s, "vendor: "), " PN: ")
			row["vendor_pn"], s, _ = strings.Cut(s, " SN: ")
			row["vendor_sn"], row["vendor_date"], _ = strings.Cut(s, " DATE: ")
		case strings.HasPrefix(s, "module temperature: "):
			row["module_temperature"], row["module_voltage"], _ = strings.Cut(strings.Replace(strings.TrimPrefix(s, "module temperature: "), " Voltage: ", " voltage: ", 1), " voltage: ")
		case f[0] == "lane" && len(f) >= 11:
			lanes, _ := row["lanes"].([]any)
			row["lanes"] = append(lanes, object{"lane": number(strings.TrimSuffix(f[1], ":"), o.Raw), "rx_power_mw": rate(f[4], o.Raw), "rx_power_dbm": rate(strings.TrimPrefix(f[6], "("), o.Raw), "tx_bias_ma": rate(f[10], o.Raw)})
		case f[0] == "RX:":
			row["rx_power"], row["tx_pwer"], _ = strings.Cut(strings.TrimPrefix(s, "RX: "), " TX: ")
		}
	}
	return rows, nil
}

func windowsInterfaces(ctx context.Context, b []byte, o Options) (any, error) {
	root := fieldsWithDefaults("host_name primary_dns_suffix node_type ip_routing_enabled wins_proxy_enabled", "dns_suffix_search_list adapters extras")
	row := root
	var current object
	continuation := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" || s == "Windows IP Configuration" {
			continue
		}
		if continuation != "" && strings.HasPrefix(line, "        ") {
			row[continuation] = append(entries(row[continuation]), s)
			continue
		}
		continuation = ""
		if strings.Contains(s, " adapter ") && strings.HasSuffix(s, ":") {
			row = fieldsWithDefaults("connection_specific_dns_suffix description physical_address dhcp_enabled autoconfiguration_enabled dhcp_server dhcpv6_iaid dhcpv6_client_duid primary_wins_server lease_expires lease_obtained netbios_over_tcpip media_state", "connection_specific_dns_suffix_search_list ipv6_addresses temporary_ipv6_addresses link_local_ipv6_addresses ipv4_addresses default_gateways dns_servers extras")
			full := strings.TrimSuffix(s, ":")
			kind, name, _ := strings.Cut(full, " adapter ")
			row["name_long"] = full
			row["name"] = name
			row["type"] = kind
			root["adapters"] = append(root["adapters"].([]any), row)
			current = nil
			continue
		}
		k, v, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		key := fieldKey(strings.TrimRight(k, " ."))
		v = strings.TrimSpace(v)
		switch key {
		case "ip_address", "ipv4_address", "autoconfiguration_ipv4_address":
			addr, status, _ := strings.Cut(v, "(")
			current = object{"address": strings.TrimSpace(addr), "subnet_mask": nil, "autoconfigured": nil, "status": nullable(strings.TrimSuffix(status, ")"))}
			if !o.Raw {
				current["autoconfigured"] = key == "autoconfiguration_ipv4_address"
			}
			list, _ := row["ipv4_addresses"].([]any)
			row["ipv4_addresses"] = append(list, current)
		case "link_local_ipv6_address", "ipv6_address", "temporary_ipv6_address":
			addr, status, _ := strings.Cut(v, "(")
			host, zone, _ := strings.Cut(strings.TrimSpace(addr), "%")
			item := object{"address": host, "prefix_length": raidNumber(zone, o.Raw), "status": nullable(strings.TrimSuffix(status, ")"))}
			if o.Raw {
				item["address"] = strings.TrimSpace(addr)
			}
			if o.Raw || key != "link_local_ipv6_address" {
				delete(item, "prefix_length")
			}
			row[key+"es"] = append(entries(row[key+"es"]), item)
		case "subnet_mask":
			if current != nil {
				current["subnet_mask"] = v
			}
		case "default_gateway", "dns_servers", "dns_suffix_search_list", "connection_specific_dns_suffix_search_list":
			if key == "default_gateway" {
				key = "default_gateways"
			}
			continuation = key
			list, _ := row[key].([]any)
			if v != "" {
				row[key] = append(list, v)
			}
		default:
			// A scalar label cannot replace an accumulated list such as adapters.
			if _, list := row[key].([]any); list {
				continue
			}
			if _, known := row[key]; known {
				row[key] = nullable(v)
				if !o.Raw && (key == "lease_expires" || key == "lease_obtained") {
					if ts, err := time.ParseInLocation("Monday, January 2, 2006 3:04:05 PM", v, o.Location); err == nil {
						row[key+"_epoch"] = ts.Unix()
						row[key+"_iso"] = ts.Format("2006-01-02T15:04:05")
					}
				}
				if !o.Raw && (v == "Yes" || v == "No" || v == "Enabled" || v == "Disabled") {
					row[key] = v == "Yes" || v == "Enabled"
				}
			}
		}
	}
	return root, nil
}

func power(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row, section object
	history := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := strings.TrimSpace(line)
		if text == "" {
			continue
		}
		k, v, ok := strings.Cut(text, ":")
		if row == nil || k == "Device" || k == "Daemon" || k == "native-path" && row["native_path"] != nil {
			row = object{}
			section = row
			history = ""
			rows = append(rows, row)
		}
		if k == "Device" || k == "Daemon" {
			row["type"] = k
			if k == "Device" {
				row["device_name"] = strings.TrimSpace(v)
			}
			continue
		}
		if strings.HasPrefix(k, "History (") {
			history = "history_" + strings.TrimSuffix(k[9:], ")")
			row[history] = []any{}
			continue
		}
		if history != "" {
			if f := strings.Fields(text); len(f) >= 3 {
				row[history] = append(entries(row[history]), object{"time": number(f[0], o.Raw), "percent_charged": rate(f[1], o.Raw), "status": f[2]})
			}
			continue
		}
		if !ok {
			section = object{"type": text}
			row["detail"] = section
			continue
		}
		key := fieldKey(k)
		v = strings.TrimSpace(v)
		if o.Raw {
			section[key] = v
			continue
		}
		section[key] = strings.Trim(v, "'")
		if key == "updated" {
			stamp, ago, _ := strings.Cut(v, " (")
			stamp = strings.Join(strings.Fields(stamp), " ")
			section[key] = stamp
			if n, _, ok := strings.Cut(ago, " "); ok {
				row["updated_seconds_ago"] = number(n, o.Raw)
			}
			if !o.Raw {
				row["updated_epoch"], row["updated_epoch_utc"] = nil, nil
				for _, layout := range []string{time.ANSIC, "Mon 2 Jan 2006 03:04:05 PM MST", "Monday 2 January 2006 03:04:05 PM MST"} {
					if ts, err := time.Parse(layout, stamp); err == nil {
						row["updated_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, o.Location).Unix()
						if strings.HasSuffix(stamp, " UTC") {
							row["updated_epoch_utc"] = ts.Unix()
						}
						break
					}
				}
			}
			continue
		}
		if o.Raw {
			continue
		}
		switch v {
		case "yes", "no":
			section[key] = v == "yes"
		case "none":
			section[key] = nil
		default:
			if percent, ok := strings.CutSuffix(v, "%"); ok {
				section[key] = rate(percent, false)
			} else if n, unit, ok := strings.Cut(v, " "); ok && rate(n, false) != nil {
				section[key] = rate(n, false)
				section[key+"_unit"] = unit
			}
		}
	}
	return rows, nil
}
