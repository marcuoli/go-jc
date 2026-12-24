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
var hostLine = regexp.MustCompile("^([^ ]+):([0-9]+) +([^ ]+) +\\((.+):([0-9]+)\\)")
var aptLine = regexp.MustCompile("^(Inst|Conf|Remv) (\\S+)(?: \\[([^]]+)\\])?(?: \\(([^()]+?) \\[([^]]+)\\]\\))?")
var fingerLine = regexp.MustCompile("^(\\S+) +(.+?) +([*]?(?:pts/|tty|console)\\S*) +(\\S+) +([A-Za-z]+ +[0-9]+ +[0-9:]+) *(.*)$")
var wifiLine = regexp.MustCompile("^([^ ]+) +(.*?) +ESSID:\"(.*)\"")
var wifiDetails = regexp.MustCompile("Mode:(\\S+) +Frequency:([0-9.]+) (\\S+) +Access Point: (\\S+)")
var wifiQuality = regexp.MustCompile("Link Quality=(\\S+) +Signal level=([-0-9]+) (\\S+)")
var bssLine = regexp.MustCompile("^BSS (\\S+?)\\s*\\(on ([^)]+)\\)")
var extLine = regexp.MustCompile("^([^ ]+) +\\(([^/]+)/([^)]+)\\)$")

func deviceRows(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		var row map[string]any
		category := ""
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
					row = map[string]any{"bssid": m[1], "interface": m[2]}
				} else {
					if row == nil {
						continue
					}
					k, v, ok := strings.Cut(s, ":")
					if !ok {
						continue
					}
					v = strings.TrimSpace(v)
					switch k {
					case "freq":
						row["freq"] = number(v, o.Raw)
					case "SSID":
						row["ssid"] = v
					case "signal":
						if o.Raw {
							row["signal"] = v
						} else {
							row["signal_dbm"] = rate(strings.TrimSuffix(v, " dBm"), false)
						}
					}
					continue
				}
			case "iwconfig":
				if m := wifiLine.FindStringSubmatch(s); m != nil {
					row = map[string]any{"name": m[1], "protocol": m[2], "essid": m[3]}
				} else {
					if row == nil {
						continue
					}
					if m := wifiDetails.FindStringSubmatch(s); m != nil {
						row["mode"] = m[1]
						row["frequency"] = decimal(m[2], o.Raw)
						row["frequency_unit"] = m[3]
						row["access_point"] = m[4]
					}
					if m := wifiQuality.FindStringSubmatch(s); m != nil {
						row["link_quality"] = m[1]
						row["signal_level"] = number(m[2], o.Raw)
						row["signal_level_unit"] = m[3]
					}
					continue
				}
			case "veracrypt":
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
				row = map[string]any{"login": m[1], "name": m[2], "tty": m[3], "idle": m[4], "login_time": m[5], "details": m[6]}
				if !o.Raw {
					row["tty_writeable"] = !strings.HasPrefix(m[3], "*")
					mins, _ := strconv.Atoi(m[4])
					row["idle_minutes"] = mins
					row["idle_hours"] = 0
					row["idle_days"] = 0
					row["total_idle_minutes"] = mins
				}
			case "systemextensionsctl":
				if strings.HasPrefix(s, "--- ") {
					category = strings.TrimPrefix(s, "--- ")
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
				row = map[string]any{"category": category, "enabled": f[0], "active": f[1], "team_id": nullable(strings.TrimPrefix(f[2], "-")), "bundle_id": m[1], "version": m[2], "build": m[3], "name": f[4], "state": strings.Trim(f[5], "[]")}
				if !o.Raw {
					row["enabled"] = f[0] == "*"
					row["active"] = f[1] == "*"
				}
			case "apt-get-sqq":
				m := aptLine.FindStringSubmatch(s)
				if m == nil {
					continue
				}
				op := m[1]
				if !o.Raw {
					op = map[string]string{"Inst": "unpack", "Conf": "configure", "Remv": "remove"}[op]
				}
				origins := strings.Fields(m[4])
				if len(origins) > 0 {
					origins = origins[1:]
				}
				row = map[string]any{"operation": op, "package": m[2], "existing_pkg_ver": nullable(m[3]), "proposed_pkg_ver": nullable(m[4]), "architecture": nullable(m[5]), "origins": origins, "broken": nil}
			}
			rows = append(rows, row)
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
