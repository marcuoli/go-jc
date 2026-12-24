package jc

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"
)

func sshConfig(server bool) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		row := map[string]any{}
		skipMatch := false
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			i := strings.IndexAny(line, " \t=")
			if i < 1 {
				return nil, errors.New("expected SSH directive and value")
			}
			key := strings.ToLower(line[:i])
			value := strings.TrimLeft(line[i:], " \t=")
			if !server && key == "host" {
				if len(row) > 0 {
					rows = append(rows, row)
				}
				row = map[string]any{}
				row["host_list"] = strings.Fields(value)
				skipMatch = false
			}
			if key == "match" {
				skipMatch = !strings.EqualFold(value, "all")
				continue
			}
			if skipMatch {
				continue
			}
			switch key {
			case "include", "sendenv", "setenv", "acceptenv":
				list, _ := row[key].([]string)
				if o.Raw {
					row[key] = append(list, value)
				} else {
					row[key] = append(list, strings.Fields(value)...)
				}
				continue
			case "localforward", "remoteforward", "dynamicforward", "certificatefile", "identityfile":
				row[key] = append(entries(row[key]), value)
				continue
			case "controlpersist", "rekeylimit":
				if !server && !o.Raw {
					fields := strings.Fields(value)
					row[key+"_seconds"] = nil
					if key == "rekeylimit" && len(fields) > 0 {
						size := strings.ToUpper(fields[0])
						unit := int64(1)
						if len(size) > 0 {
							switch size[len(size)-1] {
							case 'K':
								unit = 1 << 10
							case 'M':
								unit = 1 << 20
							case 'G':
								unit = 1 << 30
							}
						}
						row[key+"_bytes"] = nil
						if n, err := strconv.ParseInt(strings.TrimRight(size, "KMG"), 10, 64); err == nil && n >= 0 && n <= (1<<63-1)/unit {
							row[key+"_bytes"] = n * unit
						}
						fields = fields[1:]
					}
					if len(fields) > 0 {
						if n, err := strconv.Atoi(fields[0]); err == nil {
							row[key+"_seconds"] = n
						} else if d, err := time.ParseDuration(fields[0]); err == nil {
							row[key+"_seconds"] = int64(d.Seconds())
						}
					}
				}
			case "subsystem":
				parts := strings.Fields(value)
				if server && len(parts) > 1 {
					n := parts[0]
					c := strings.TrimSpace(strings.TrimPrefix(value, n))
					row["subsystem_list"] = append(entries(row["subsystem_list"]), object{"name": n, "command": c})
					if !o.Raw {
						row["subsystem"] = n
						row["subsystem_command"] = c
						continue
					}
				}
			case "casignaturealgorithms", "ciphers", "gssapikexalgorithms", "hostbasedacceptedalgorithms", "hostkeyalgorithms", "kexalgorithms", "macs", "pubkeyacceptedalgorithms", "hostbasedacceptedkeytypes", "pubkeyacceptedkeytypes", "preferredauthentications", "proxyjump", "kbdinteractivedevices":
				if value != "" && strings.ContainsAny(value[:1], "+-^") {
					row[key+"_strategy"] = value[:1]
					value = value[1:]
				}
				if !o.Raw {
					row[key] = strings.Split(value, ",")
					continue
				}
			case "canonicaldomains", "canonicalizepermittedcnames", "globalknownhostsfile", "ipqos", "logverbose", "permitremoteopen", "userknownhostsfile":
				if !o.Raw {
					row[key] = strings.Fields(value)
					continue
				}
			case "canonicalizemaxdots", "connectionattempts", "numberofpasswordprompts", "protocol", "requiredrsasize", "serveralivecountmax", "connecttimeout", "forwardx11timeout", "serveraliveinterval":
				if !server && !o.Raw {
					row[key] = number(value, false)
					continue
				}
			}
			if server && !o.Raw {
				switch key {
				case "clientalivecountmax", "clientaliveinterval", "logingracetime", "maxauthtries", "maxsessions", "x11displayoffset", "x11maxdisplays":
					row[key] = number(value, false)
					continue
				case "maxstartups", "rekeylimit":
					keys := []string{"maxstartups", "maxstartups_rate", "maxstartups_full"}
					if key == "rekeylimit" {
						keys = []string{"rekeylimit", "rekeylimit_time"}
					}
					for j, v := range strings.Fields(strings.ReplaceAll(value, ":", " ")) {
						if j < len(keys) {
							row[keys[j]] = number(v, false)
						}
					}
					continue
				case "authorizedkeysfile", "ipqos", "permitopen", "permitlisten":
					list, _ := row[key].([]string)
					row[key] = append(list, strings.Fields(value)...)
					continue
				}
			}
			var v any = value
			if key == "port" {
				v = number(value, o.Raw)
			}
			if server && (key == "port" || key == "listenaddress" || key == "hostkey") {
				list, _ := row[key].([]any)
				row[key] = append(list, v)
			} else {
				row[key] = v
			}
		}
		if server {
			return row, nil
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
		return rows, nil
	}
}

func timestamp(_ context.Context, b []byte, _ Options) (any, error) {
	seconds, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return nil, err
	}
	instant := time.Unix(seconds, 0)
	return map[string]any{"naive": calendar(instant.Local(), false), "utc": calendar(instant.UTC(), true)}, nil
}
func calendar(t time.Time, utc bool) map[string]any {
	_, week := t.ISOWeek()
	r := map[string]any{
		"year": t.Year(), "month": t.Format("Jan"), "month_num": int(t.Month()), "day": t.Day(),
		"weekday": t.Format("Mon"), "weekday_num": (int(t.Weekday())+6)%7 + 1,
		"hour": (t.Hour()+11)%12 + 1, "hour_24": t.Hour(), "minute": t.Minute(), "second": t.Second(),
		"period": t.Format("PM"), "day_of_year": t.YearDay(), "week_of_year": week, "iso": t.Format("2006-01-02T15:04:05"),
	}
	if utc {
		r["utc_offset"] = t.Format("-0700")
		r["iso"] = t.Format("2006-01-02T15:04:05-07:00")
	}
	return r
}
