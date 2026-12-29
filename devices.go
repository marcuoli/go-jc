package jc

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var batteryLine = regexp.MustCompile("^Battery ([0-9]+): ([^,]+), ([0-9]+)%(?:, ([0-9:]+) (?:remaining|until charged))?")
var playLine = regexp.MustCompile("^play #([0-9]+) \\(([^)]+)\\): (.*?) *TAGS: \\[(.*)\\]")
var hostLine = regexp.MustCompile("^([^ ]+):([0-9*]+) +([^ ]+) +\\((.+):([0-9]+)\\)")
var aptLine = regexp.MustCompile("^(Inst|Conf|Remv|Purg) (\\S+)(?: \\[([^]]+)\\])?(?: \\(([^()]+?) \\[([^]]+)\\]\\))?")
var fingerLine = regexp.MustCompile("^(\\S+) +(.+?) +([*]?(?:pts/|tty|con|s[0-9])\\S*) +(?:([0-9:d]+) +)?([A-Za-z]+ +(?:[0-9]+ +)?[0-9:]+) *(.*)$")

func scanNumber(s string) any {
	if n := raidNumber(s, false); n != nil {
		return n
	}
	if n := rate(s, false); n != nil {
		return n
	}
	return s
}

func scanValue(row object, k, v string, raw bool) {
	if raw {
		row[k] = v
		return
	}
	switch k {
	case "supported_rates", "extended_supported_rates":
		rates, selected := []any{}, []any{}
		for _, part := range strings.Fields(v) {
			n := scanNumber(strings.TrimSuffix(part, "*"))
			rates = append(rates, n)
			if strings.HasSuffix(part, "*") {
				selected = append(selected, n)
			}
		}
		row[k] = rates
		if k == "supported_rates" {
			row["selected_rates"] = selected
		}
		return
	case "country":
		country, env, _ := strings.Cut(v, "Environment:")
		if strings.TrimSpace(country) != "" {
			row[k] = strings.TrimSpace(country)
		} else {
			delete(row, k)
		}
		if words := strings.Fields(env); len(words) > 0 {
			row["environment"] = words[0]
		}
		return
	case "ds_parameter_set":
		k += "_channel"
		v = strings.TrimPrefix(v, "channel ")
	case "tsf", "signal", "beacon_interval", "last_seen", "max_amsdu_length", "power_constraint":
		k += map[string]string{"tsf": "_usec", "signal": "_dbm", "beacon_interval": "_tus", "last_seen": "_ms", "max_amsdu_length": "_bytes", "power_constraint": "_db"}[k]
		v, _, _ = strings.Cut(v, " ")
	}
	row[k] = scanNumber(v)
}

var wifiLine = regexp.MustCompile("^([^ ]+) +(.*?) +ESSID:(.*)$")
var wifiDetails = regexp.MustCompile("Mode:(\\S+) +Frequency:([0-9.]+) (\\S+) +Access Point: (\\S+)")
var wifiQuality = regexp.MustCompile("Link Quality=(\\S+) +Signal level=([-0-9]+) (\\S+)")
var bssLine = regexp.MustCompile("^BSS (\\S+?)\\s*\\(on ([^)]+)\\)")
var extLine = regexp.MustCompile("^([^ ]+) +\\(([^/]+)/([^)]+)\\)$")

func deviceRows(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		var row map[string]any
		category := ""
		element := ""
		deferred := false
		verboseVolume := name == "veracrypt" && strings.HasPrefix(strings.TrimSpace(string(b)), "Slot: ")
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			s := strings.TrimSpace(line)
			if s == "" {
				continue
			}
			switch name {
			case "acpi":
				head, body, ok := strings.Cut(s, ": ")
				f := strings.Fields(head)
				v := strings.Fields(body)
				if !ok || len(f) != 2 || len(v) == 0 {
					return nil, errors.New("invalid ACPI record")
				}
				id := number(f[1], o.Raw)
				same := row != nil && row["type"] == f[0] && row["id"] == id
				if !same {
					row = object{"type": f[0], "id": id}
				}
				switch f[0] {
				case "Cooling":
					row["messages"] = append(entries(row["messages"]), body)
					if same {
						continue
					}
				case "Adapter":
					row["on-line"] = body == "on-line"
				case "Thermal":
					if len(v) < 4 {
						return nil, errors.New("short thermal record")
					}
					temp := rate(v[len(v)-3], o.Raw)
					unit := v[len(v)-1]
					if v[0] == "trip" && len(v) >= 10 {
						row["trip_points"] = append(entries(row["trip_points"]), object{"id": number(v[2], o.Raw), "switches_to_mode": v[6], "temperature": temp, "temperature_unit": unit})
						if same {
							continue
						}
					} else {
						row["mode"] = strings.TrimSuffix(v[0], ",")
						row["temperature"] = temp
						row["temperature_unit"] = unit
					}
				case "Battery":
					if v[0] == "design" && len(v) >= 11 {
						row["design_capacity_"+strings.ToLower(strings.TrimSuffix(v[3], ","))] = number(v[2], o.Raw)
						row["last_full_capacity"] = number(v[7], o.Raw)
						row["last_full_capacity_percent"] = number(strings.TrimSuffix(v[10], "%"), o.Raw)
						if same {
							continue
						}
					} else {
						m := batteryLine.FindStringSubmatch(s)
						if m == nil {
							return nil, errors.New("unsupported ACPI record")
						}
						row = map[string]any{"type": "Battery", "id": number(m[1], o.Raw), "state": m[2], "charge_percent": number(m[3], o.Raw)}
						if m[4] != "" {
							key := "charge_remaining"
							if strings.HasSuffix(s, "until charged") {
								key = "until_charged"
							}
							row[key] = m[4]
							if !o.Raw {
								total := 0
								for j, part := range strings.Split(m[4], ":") {
									if j >= 3 {
										return nil, errors.New("invalid charge duration")
									}
									n, err := strconv.Atoi(part)
									if err != nil {
										return nil, err
									}
									row[key+"_"+[]string{"hours", "minutes", "seconds"}[j]] = n
									total = total*60 + n
								}
								row[key+"_total_seconds"] = total
							}
						}
					}
				default:
					return nil, errors.New("unknown ACPI device")
				}
			case "iw-scan":
				if m := bssLine.FindStringSubmatch(s); m != nil {
					row = object{"bssid": m[1], "interface": m[2]}
					category, element = "", ""
				} else {
					if row == nil || strings.HasPrefix(s, "Maximum RX AMPDU length") {
						continue
					}
					k, v, ok := strings.Cut(strings.TrimLeft(line, " \t"), ":")
					if !ok {
						continue
					}
					sub := strings.HasPrefix(k, "*")
					k = fieldKey(strings.NewReplacer("*", "", "(", "", ")", "", ",", "").Replace(k))
					if v == "" {
						category = k + "_"
						if o.Raw {
							row[category+k] = ""
						}
						continue
					}
					if !sub {
						element = k
					} else if element == "wpa" {
						k = "wpa_" + k
					}
					k = category + k
					if strings.HasSuffix(k, "ssid") && row[k] != nil {
						continue
					}
					if len(v)-len(strings.TrimLeft(v, " \t")) >= 2 {
						v = strings.TrimPrefix(strings.TrimSpace(v), "* ")
					}
					scanValue(row, k, strings.TrimSpace(v), o.Raw)
					continue
				}
			case "iwconfig":
				if m := wifiLine.FindStringSubmatch(s); m != nil {
					row = map[string]any{"name": m[1], "protocol": m[2], "essid": strings.Trim(m[3], "\"")}
					if m[3] == "off/any" {
						delete(row, "essid")
					}
					if i := strings.LastIndex(m[3], "\" ["); i > 0 {
						row["essid"] = m[3][1:i]
					}
				} else {
					newDevice := strings.Contains(s, "IEEE ") && strings.Contains(s, "Mode:")
					if newDevice {
						fields := accountSeparator.Split(s, 3)
						if len(fields) != 3 {
							continue
						}
						row = object{"name": fields[0], "protocol": fields[1]}
						s = fields[2]
					}
					if row == nil {
						continue
					}
					if m := wifiDetails.FindStringSubmatch(s); m != nil {
						row["mode"] = m[1]
						row["frequency"] = decimal(m[2], o.Raw)
						row["frequency_unit"] = m[3]
						row["access_point"] = m[4]
					}
					for _, field := range accountSeparator.Split(strings.ReplaceAll(s, " Invalid misc:", "  Invalid misc:"), -1) {
						k, v, ok := strings.Cut(field, "=")
						if !ok {
							k, v, _ = strings.Cut(field, ":")
						}
						key := fieldKey(k)
						switch key {
						case "mode":
							row[key] = v
						case "frequency":
							n, u, _ := strings.Cut(v, " ")
							row[key] = rate(n, o.Raw)
							row[key+"_unit"] = u
						case "bit_rate", "tx_power":
							n, u, _ := strings.Cut(v, " ")
							row[key] = number(n, o.Raw)
							if key == "bit_rate" {
								row[key] = rate(n, o.Raw)
							}
							row[key+"_unit"] = u
						case "retry_short_limit", "rx_invalid_nwid", "rx_invalid_crypt", "rx_invalid_frag", "tx_excessive_retries", "invalid_misc", "missed_beacon":
							row[key] = number(v, o.Raw)
						case "power_management", "rts_thr", "fragment_thr":
							if strings.HasSuffix(key, "_thr") {
								key += "eshold"
							}
							row[key] = number(v, o.Raw)
							if !o.Raw && (v == "on" || v == "off") {
								row[key] = v == "on"
							}
						}
					}
					if m := wifiQuality.FindStringSubmatch(s); m != nil {
						row["link_quality"] = m[1]
						row["signal_level"] = number(m[2], o.Raw)
						row["signal_level_unit"] = m[3]
					}
					if !newDevice {
						continue
					}
				}
			case "veracrypt":
				if key, v, ok := strings.Cut(s, ": "); ok && verboseVolume && (key == "Slot" || row != nil && row["slot"] != nil && raidNumber(key, false) == nil) {
					if key == "Slot" {
						row = object{"slot": number(v, false)}
						rows = append(rows, row)
						continue
					}
					if key == "Volume Format Version" {
						row["format_version"] = number(v, false)
						continue
					}
					if field := map[string]string{"Volume": "path", "Virtual Device": "device", "Mount Directory": "mountpoint", "Size": "size", "Type": "type", "Read-Only": "readonly", "Hidden Volume Protected": "hidden_protected", "Encryption Algorithm": "encryption_algo", "Primary Key Size": "pk_size", "Secondary Key Size (XTS Mode)": "sk_size", "Block Size": "block_size", "Mode of Operation": "mode", "PKCS-5 PRF": "prf", "Embedded Backup Header": "backup_header"}[key]; field != "" {
						row[field] = v
					}
					continue
				}
				f := strings.Fields(s)
				if len(f) < 4 || raidNumber(strings.TrimSuffix(f[0], ":"), false) == nil {
					continue
				}
				row = map[string]any{"slot": number(strings.TrimSuffix(f[0], ":"), false), "path": strings.Join(f[1:len(f)-2], " "), "device": f[len(f)-2], "mountpoint": f[len(f)-1]}
			case "finger":
				if strings.HasPrefix(s, "Login ") {
					continue
				}
				m := fingerLine.FindStringSubmatch(s)
				if m == nil {
					return nil, errors.New("unsupported finger layout")
				}
				row = map[string]any{"login": m[1], "name": m[2], "tty": m[3], "idle": nullable(m[4]), "login_time": m[5]}
				if len(strings.Fields(m[5])) < 3 {
					delete(row, "login_time")
				}
				if m[6] != "" || o.Raw && strings.HasSuffix(strings.TrimSuffix(line, "\r"), " ") {
					row["details"] = m[6]
				}
				if !o.Raw {
					row["tty_writeable"] = !strings.HasPrefix(m[3], "*")
					row["tty"] = strings.TrimPrefix(m[3], "*")
					mins, _ := strconv.Atoi(m[4])
					hours, days := 0, 0
					if h, n, ok := strings.Cut(m[4], ":"); ok {
						hours, _ = strconv.Atoi(h)
						mins, _ = strconv.Atoi(n)
					}
					if d, ok := strings.CutSuffix(m[4], "d"); ok {
						days, _ = strconv.Atoi(d)
					}
					row["idle_minutes"] = mins
					row["idle_hours"] = hours
					row["idle_days"] = days
					row["total_idle_minutes"] = days*1440 + hours*60 + mins
				}
			case "systemextensionsctl":
				if strings.HasPrefix(s, "--- ") {
					category, _, _ = strings.Cut(strings.TrimPrefix(s, "--- "), " (")
					continue
				}
				if category == "" || strings.HasPrefix(s, "enabled") {
					continue
				}
				f := strings.Split(line, "\t")
				if len(f) < 6 {
					return nil, errors.New("invalid system extension row")
				}
				m := extLine.FindStringSubmatch(f[3])
				if m == nil {
					return nil, errors.New("invalid extension version")
				}
				row = map[string]any{"category": category, "enabled": f[0], "active": f[1], "team_id": f[2], "bundle_id": m[1], "version": m[2], "build": m[3], "name": f[4], "state": strings.Trim(f[5], "[]")}
				if !o.Raw {
					row["team_id"] = nullable(strings.TrimPrefix(f[2], "-"))
				}
				if !o.Raw {
					row["enabled"] = f[0] == "*"
					row["active"] = f[1] == "*"
				}
			case "apt-get-sqq":
				if strings.Contains(s, "deferred due to phasing:") {
					deferred = true
					continue
				}
				if deferred && strings.HasPrefix(line, " ") {
					for _, pkg := range strings.Fields(line) {
						operation := "defer"
						if o.Raw {
							operation = "Deferred"
						}
						rows = append(rows, object{"package": pkg, "operation": operation, "proposed_pkg_ver": nil, "existing_pkg_ver": nil, "origins": []string{}, "architecture": nil, "broken": nil})
					}
					continue
				}
				deferred = false
				m := aptLine.FindStringSubmatch(s)
				if m == nil {
					continue
				}
				op := m[1]
				if !o.Raw {
					op = map[string]string{"Inst": "unpack", "Conf": "configure", "Remv": "remove", "Purg": "purge"}[op]
				}
				proposal, existing, _ := strings.Cut(m[4], ", ")
				existing, _, _ = strings.Cut(existing, ", ")
				origins := []string{}
				if _, origin, ok := strings.Cut(m[4], " "); ok {
					origins = strings.Split(origin, ", ")
				}
				row = object{"operation": op, "package": m[2], "existing_pkg_ver": nullable(existing), "proposed_pkg_ver": nullable(proposal), "architecture": nullable(m[5]), "origins": origins, "broken": nullable(m[3])}
			}
			rows = append(rows, row)
		}
		if name == "iw-scan" && !o.Raw {
			for _, item := range rows {
				for k, v := range obj(item) {
					if v == "" {
						delete(obj(item), k)
					}
				}
			}
		}
		return rows, nil
	}
}

func certbot(ctx context.Context, b []byte, o Options) (any, error) {
	var account object
	rows := []any{}
	var row map[string]any
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		k, v, _ := strings.Cut(strings.TrimSpace(line), ": ")
		if server, ok := strings.CutPrefix(k, "Account details for server "); ok {
			account = object{"server": strings.TrimSuffix(server, ":")}
			continue
		}
		if account != nil {
			if k == "Account URL" {
				account["url"] = v
			}
			if k == "Email contact" {
				account["email"] = v
			}
			continue
		}
		if k == "Certificate Name" {
			row = map[string]any{"name": v}
			rows = append(rows, row)
			continue
		}
		if row == nil {
			continue
		}
		switch k {
		case "Domains":
			row["domains"] = strings.Fields(v)
		case "Expiry Date":
			date, state, _ := strings.Cut(v, " (")
			row["expiration_date"] = date
			row["validity"] = strings.TrimPrefix(strings.TrimSuffix(state, ")"), "VALID: ")
			if !o.Raw {
				ts, err := time.Parse("2006-01-02 15:04:05-07:00", date)
				if err != nil {
					return nil, err
				}
				row["expiration_date_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, o.Location).Unix()
				row["expiration_date_epoch_utc"] = ts.Unix()
				row["expiration_date_iso"] = ts.Format("2006-01-02T15:04:05-07:00")
			}
		case "Certificate Path", "Private Key Path", "Key Type", "Serial Number":
			row[fieldKey(k)] = v
		}
	}
	if account != nil {
		return object{"account": account}, nil
	}
	return map[string]any{"certificates": rows}, nil
}
