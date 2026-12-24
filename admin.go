package jc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"howett.net/plist"
)

func propertyList(_ context.Context, b []byte, _ Options) (any, error) {
	var v any
	_, err := plist.Unmarshal(b, &v)
	return v, err
}

func fieldKey(k string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.ReplaceAll(k, "-", " ")), "_"))
}
func adminFields(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		root := map[string]any{}
		row := root
		items := []any{}
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			text := strings.TrimSpace(line)
			if text == "" || strings.HasPrefix(text, "#") {
				continue
			}
			switch name {

			case "update-alt-q":
				if strings.HasPrefix(line, " ") {
					if k, v, ok := strings.Cut(text, " "); ok {
						row["slaves"] = append(entries(row["slaves"]), object{"name": k, "path": strings.TrimSpace(v)})
					}
					continue
				}
			case "nsd-control":
				if strings.HasPrefix(text, "key: ") {
					key := object{}
					f := strings.Fields(text)[1:]
					for i := 0; i+1 < len(f); i += 2 {
						key[strings.TrimSuffix(f[i], ":")] = strings.Trim(f[i+1], "\"")
					}
					items = append(items, object{"key": key})
					continue
				}
				if k, v, ok := strings.Cut(text, ":"); ok {
					k = strings.TrimSpace(k)
					v = strings.Trim(strings.TrimSpace(v), "\"")
					if k == "zone" {
						row = object{}
						items = append(items, object{"zone": v, "status": row})
					} else {
						row[k] = number(v, false)
					}
				} else if k, v, ok := strings.Cut(text, "="); ok {
					row[k] = decimal(v, false)
				} else {
					row["command"] = text
				}
				continue
			case "php-fpm":
				_, text, _ = strings.Cut(text, "NOTICE:")
				text = strings.TrimSpace(text)
				if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
					row = map[string]any{"type": strings.Trim(text, "[]")}
					items = append(items, row)
				} else if k, v, ok := strings.Cut(text, " ="); ok {
					row[k] = strings.TrimSpace(v)
				}
				continue
			}
			k, v, ok := strings.Cut(text, ":")
			if !ok {
				continue
			}
			key := fieldKey(k)
			v = strings.TrimSpace(v)
			switch name {
			case "mdadm":
				if !strings.Contains(strings.TrimSpace(k), " ") {
					row[key] = v
				}
			case "update-alt-q":
				if key == "alternative" {
					row = map[string]any{}
					items = append(items, row)
				}
				if key == "priority" {
					row[key] = number(v, o.Raw)
				} else {
					row[key] = v
				}
			case "needrestart":
				if key == "needrestart_ucsta" || key == "needrestart_ucurr" || key == "needrestart_uccur" || key == "needrestart_ucexp" {
					continue
				}
				multiple := key == "needrestart_pid" || key == "needrestart_svc" || key == "needrestart_cont" || key == "needrestart_sess"
				if !o.Raw {
					rename := map[string]string{"needrestart_pid": "pid", "needrestart_ver": "version", "needrestart_kcur": "running_kernel_version", "needrestart_ksta": "kernel_status", "needrestart_svc": "service", "needrestart_kexp": "expected_kernel_version", "needrestart_cont": "container", "needrestart_sess": "session"}
					if rename[key] != "" {
						key = rename[key]
					}
				}
				if key == "container" {
					row[key] = v
					key = "container_list"
				}
				if multiple {
					list, _ := row[key].([]string)
					row[key] = append(list, v)
				} else if key == "kernel_status" {
					row[key] = number(v, false)
				} else {
					row[key] = v
				}
			case "ics":
				if key == "begin" && v != "VCALENDAR" {
					row = map[string]any{"type": v}
					items = append(items, row)
					continue
				}
				if key == "end" {
					row = root
					continue
				}
				if row["type"] != nil {
					row[key] = v
				}
			default:
				return nil, fmt.Errorf("unsupported %s field on line %d", name, i+1)
			}
		}
		switch name {
		case "update-alt-q":
			root["alternatives"] = items
		case "php-fpm", "ics":
			return items, nil
		case "nsd-control":
			if len(root) > 0 {
				items = append(items, root)
			}
			return items, nil
		}
		return root, nil
	}
}

var accountSeparator = regexp.MustCompile("  +")

func accounts(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		var row map[string]any
		result := map[string]any{"domain": ""}
		members := false
		field := ""
		if name == "net-localgroup" {
			result["domain"] = nil
			result["comment"] = nil
		}
		for _, s := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			s = strings.TrimSpace(s)
			if s == "" || strings.HasPrefix(s, "The command completed") {
				continue
			}
			if members && row == nil {
				if name == "net-localgroup" {
					rows = append(rows, object{"name": strings.TrimPrefix(s, "*"), "members": []string{}})
				} else {
					for _, user := range accountSeparator.Split(s, -1) {
						rows = append(rows, object{"user_name": user})
					}
				}
				continue
			}
			if origin, ok := strings.CutPrefix(s, "Aliases for "); ok {
				result["account_origin"] = origin
				continue
			}
			if origin, ok := strings.CutPrefix(s, "User accounts for "); ok {
				result["account_origin"] = origin
				continue
			}
			if strings.HasPrefix(s, "-----") {
				members = true
				continue
			}
			if members && row != nil {
				row["members"] = append(row["members"].([]string), s)
				continue
			}
			if row != nil && field == "logon_hours_allowed" && len(accountSeparator.Split(s, 2)) == 1 {
				row[field] = asText(row[field]) + ", " + s
				continue
			}
			pair := accountSeparator.Split(s, 2)
			if len(pair) != 2 {
				continue
			}
			key := fieldKey(strings.ReplaceAll(pair[0], "/", " "))
			field = key
			switch key {
			case "alias_name":
				row = map[string]any{"name": pair[1], "members": []string{}}
				result["account_origin"] = nil
				result["domain"] = nil
				rows = append(rows, row)
			case "user_name":
				row = map[string]any{key: pair[1]}
				rows = append(rows, row)
			case "country_code":
				continue
			case "comment":
				if name == "net-localgroup" {
					result["comment"] = pair[1]
				} else if row != nil {
					row[key] = pair[1]
				}
			default:
				if row != nil {
					if !o.Raw && (pair[1] == "Yes" || pair[1] == "No") {
						row[key] = pair[1] == "Yes"
					} else {
						row[key] = pair[1]
						if !o.Raw {
							if ts, e := time.Parse("1/2/2006 3:04:05 PM", pair[1]); e == nil {
								row[key] = ts.Format("2006-01-02T15:04:05")
							}
							if strings.HasSuffix(key, "_memberships") {
								groups := []string{}
								for _, g := range strings.Split(pair[1], "*") {
									g = strings.TrimSpace(g)
									if g != "" && g != "None" {
										groups = append(groups, g)
									}
								}
								row[key] = groups
							}
						}
					}
				}
			}
		}
		if name == "net-localgroup" {
			result["groups"] = rows
		} else {
			result["user_accounts"] = rows
		}
		return result, nil
	}
}

func subtitles(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	for _, block := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(block) == "" {
			continue
		}
		f := strings.SplitN(strings.TrimSpace(block), "\n", 3)
		if len(f) != 3 {
			return nil, errors.New("invalid subtitle block")
		}
		row := map[string]any{"index": number(f[0], o.Raw), "content": f[2]}
		start, end, _ := strings.Cut(f[1], " --> ")
		for key, value := range map[string]string{"start": start, "end": end} {
			parts := strings.Split(strings.ReplaceAll(value, ",", ":"), ":")
			if len(parts) != 4 {
				return nil, errors.New("invalid subtitle timestamp")
			}
			ts := map[string]any{"timestamp": value}
			for i, k := range []string{"hours", "minutes", "seconds", "milliseconds"} {
				ts[k] = number(parts[i], o.Raw)
			}
			row[key] = ts
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func pools(status bool) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		var pool map[string]any
		config := false
		field, parent := "", ""
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			s := strings.TrimSpace(line)
			if s == "" {
				continue
			}
			f := strings.Fields(s)
			if !status {
				if f[0] == "pool" || strings.HasPrefix(s, "-") || f[0] == "capacity" {
					continue
				}
				if len(f) != 7 {
					return nil, errors.New("invalid zpool I/O row")
				}
				row := map[string]any{"pool": f[0]}
				if line[0] == ' ' {
					row["parent"] = parent
				} else {
					parent = f[0]
				}
				for i, k := range []string{"cap_alloc", "cap_free", "ops_read", "ops_write", "bw_read", "bw_write"} {
					v := f[i+1]
					if !o.Raw && strings.HasPrefix(k, "ops_") {
						row[k] = dfBytes(v)
					} else if !o.Raw && v == "-" {
						row[k] = nil
					} else if !o.Raw && strings.ContainsAny(v[len(v)-1:], "KMGTPE") {
						row[k+"_unit"] = v[len(v)-1:]
						row[k] = rate(v[:len(v)-1], false)
					} else {
						row[k] = number(v, o.Raw)
					}
				}
				rows = append(rows, row)
				continue
			}
			if k, v, ok := strings.Cut(s, ":"); ok && !strings.Contains(k, " ") && !strings.HasPrefix(line, "\t") && (v == "" || strings.HasPrefix(v, " ")) {
				field = k
				if k == "pool" {
					pool = map[string]any{}
					rows = append(rows, pool)
				}
				if pool == nil {
					continue
				}
				config = k == "config"
				if config {
					pool[k] = []any{}
				} else {
					pool[k] = strings.TrimSpace(v)
				}
			} else if config && f[0] != "NAME" {
				var state any
				if len(f) > 1 {
					state = f[1]
				}
				item := object{"name": f[0], "state": state, "read": nil, "write": nil, "checksum": nil}
				start := 2
				if len(f) >= 5 && dfBytes(f[2]) != nil {
					for j, k := range []string{"read", "write", "checksum"} {
						if o.Raw {
							item[k] = f[j+2]
						} else {
							item[k] = dfBytes(f[j+2])
						}
					}
					start = 5
				}
				if len(f) > start {
					item["errors"] = strings.Join(f[start:], " ")
				}
				pool["config"] = append(entries(pool["config"]), item)
			} else if pool != nil && !config && field != "" {
				pool[field] = asText(pool[field]) + "\n" + s
			}
		}
		return rows, nil
	}
}
