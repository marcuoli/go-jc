package jc

import (
	"context"
	"strings"
	"time"
)

func windowsInfo(ctx context.Context, b []byte, o Options) (any, error) {
	r := object{}
	var card object
	section := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "Virtual Memory:") {
			s = strings.Replace(s, ":", "", 1)
		}
		k, v, _ := strings.Cut(s, ":")
		v = strings.TrimSpace(v)
		key := fieldKey(strings.ReplaceAll(k, "(s)", "s"))
		if strings.HasPrefix(line, " ") {
			switch section {
			case "processors", "hotfixs":
				if v != "" {
					r[section] = append(entries(r[section]), v)
				}
			case "hyper_v_requirements":
				obj(r["hyperv_requirements"])[key] = v == "Yes"
				if o.Raw {
					obj(r["hyperv_requirements"])[key] = v
				}
			case "network_cards":
				if strings.HasPrefix(k, "[") {
					if card == nil || len(line)-len(strings.TrimLeft(line, " ")) < 30 {
						card = fieldsWithDefaults("connection_name status dhcp_enabled dhcp_server", "ip_addresses")
						card["name"] = v
						if !o.Raw {
							card["dhcp_enabled"] = false
						} else {
							card["dhcp_enabled"] = "No"
							card["dhcp_server"] = ""
							card["status"] = ""
						}
						r[section] = append(entries(r[section]), card)
					} else {
						card["ip_addresses"] = append(entries(card["ip_addresses"]), v)
					}
				} else if card != nil && v != "" {
					card[key] = v
					if key == "dhcp_enabled" && !o.Raw {
						card[key] = v == "Yes"
					}
				}
			}
			continue
		}
		section = key
		switch key {
		case "processors", "hotfixs", "network_cards":
			r[key] = []any{}
		case "hyper_v_requirements":
			h := object{}
			if label, value, ok := strings.Cut(v, ":"); ok {
				h[fieldKey(label)] = strings.TrimSpace(value) == "Yes"
				if o.Raw {
					h[fieldKey(label)] = strings.TrimSpace(value)
				}
			}
			r["hyperv_requirements"] = h
		default:
			if o.Raw && strings.HasSuffix(v, " MB") && strings.Contains(key, "memory") {
				r[key+"_mb"] = v
			} else if !o.Raw && strings.HasSuffix(v, " MB") && strings.Contains(key, "memory") {
				r[key+"_mb"] = number(strings.ReplaceAll(strings.TrimSuffix(v, " MB"), ",", ""), false)
			} else {
				if o.Raw {
					r[key] = v
				} else {
					r[key] = nullable(v)
				}
			}
		}
	}
	if !o.Raw {
		for _, k := range []string{"original_install_date", "system_boot_time"} {
			if r[k] == nil {
				continue
			}
			r[k+"_epoch"], r[k+"_epoch_utc"] = nil, nil
			if ts, e := time.ParseInLocation("1/2/2006, 3:04:05 PM", asText(r[k]), o.Location); e == nil {
				r[k+"_epoch"] = ts.Unix()
				if strings.HasPrefix(asText(r["time_zone"]), "(UTC)") || strings.HasPrefix(asText(r["time_zone"]), "(UTC+00:00)") {
					_, offset := ts.Zone()
					r[k+"_epoch_utc"] = ts.Unix() + int64(offset)
				}
			}
		}
	}
	return r, nil
}
