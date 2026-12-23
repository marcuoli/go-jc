package jc

import (
	"context"
	"errors"
	"strings"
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

func unixInterfaces(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch {
		case len(f) > 1 && strings.HasPrefix(f[1], "flags="):
			row = fieldsWithDefaults("type mac_addr ipv4_addr ipv4_mask ipv4_bcast ipv6_addr ipv6_mask ipv6_scope ipv6_type metric rx_packets rx_errors rx_dropped rx_overruns rx_frame tx_packets tx_errors tx_dropped tx_overruns tx_carrier tx_collisions rx_bytes tx_bytes", "")
			row["name"] = strings.TrimSuffix(f[0], ":")
			flags, state, _ := strings.Cut(strings.TrimPrefix(f[1], "flags="), "<")
			row["flags"] = number(flags, o.Raw)
			state = strings.TrimSuffix(state, ">")
			row["state"] = state
			if !o.Raw {
				row["state"] = strings.Split(state, ",")
			}
			for i, v := range f {
				if v == "mtu" && i+1 < len(f) {
					row["mtu"] = number(f[i+1], o.Raw)
				}
			}
			rows = append(rows, row)
		case row == nil:
			return nil, errors.New("unsupported ifconfig layout")
		case f[0] == "inet" && len(f) >= 2:
			addr := object{"address": f[1]}
			for i := 2; i+1 < len(f); i += 2 {
				switch f[i] {
				case "netmask":
					addr["mask"] = f[i+1]
				case "broadcast":
					addr["broadcast"] = f[i+1]
				}
			}
			list, _ := row["ipv4"].([]any)
			if len(list) == 0 {
				row["ipv4_addr"] = f[1]
				row["ipv4_mask"] = addr["mask"]
				row["ipv4_bcast"] = addr["broadcast"]
			}
			row["ipv4"] = append(list, addr)
		case f[0] == "inet6" && len(f) >= 2:
			row["ipv6_addr"] = f[1]
			if len(f) > 3 {
				row["ipv6_mask"] = number(f[3], o.Raw)
			}
		case f[0] == "ether" && len(f) > 1:
			row["mac_addr"] = f[1]
			row["type"] = strings.Trim(f[len(f)-1], "()")
		case f[0] == "RX" || f[0] == "TX":
			for i := 1; i+1 < len(f); i += 2 {
				if strings.HasPrefix(f[i], "(") {
					break
				}
				row[strings.ToLower(f[0])+"_"+f[i]] = number(f[i+1], o.Raw)
			}
		}
	}
	return rows, nil
}

func windowsInterfaces(ctx context.Context, b []byte, o Options) (any, error) {
	root := fieldsWithDefaults("host_name primary_dns_suffix node_type ip_routing_enabled wins_proxy_enabled", "dns_suffix_search_list adapters extras")
	row := root
	var current object
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" || s == "Windows IP Configuration" {
			continue
		}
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
		case "ipv4_address", "autoconfiguration_ipv4_address":
			addr, status, _ := strings.Cut(v, "(")
			current = object{"address": strings.TrimSpace(addr), "subnet_mask": nil, "autoconfigured": nil, "status": nullable(strings.TrimSuffix(status, ")"))}
			if !o.Raw {
				current["autoconfigured"] = key != "ipv4_address"
			}
			list, _ := row["ipv4_addresses"].([]any)
			row["ipv4_addresses"] = append(list, current)
		case "subnet_mask":
			if current != nil {
				current["subnet_mask"] = v
			}
		case "default_gateway", "dns_servers", "dns_suffix_search_list":
			if key == "default_gateway" {
				key = "default_gateways"
			}
			list, _ := row[key].([]any)
			if v != "" {
				row[key] = append(list, v)
			}
		default:
			if _, known := row[key]; known {
				row[key] = nullable(v)
				if !o.Raw && (v == "Yes" || v == "No") {
					row[key] = v == "Yes"
				}
			}
		}
	}
	return root, nil
}

func power(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row, section object
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := strings.TrimSpace(line)
		if text == "" {
			continue
		}
		k, v, ok := strings.Cut(text, ":")
		if row == nil || k == "native-path" && row["native_path"] != nil {
			row = object{}
			section = row
			rows = append(rows, row)
		}
		if !ok {
			section = object{"type": text}
			row["detail"] = section
			continue
		}
		key := fieldKey(k)
		v = strings.TrimSpace(v)
		section[key] = v
		if !o.Raw {
			switch v {
			case "yes", "no":
				section[key] = v == "yes"
			default:
				if percent, ok := strings.CutSuffix(v, "%"); ok {
					section[key] = rate(percent, false)
				} else {
					section[key] = decimal(v, false)
				}
			}
		}
	}
	return rows, nil
}
