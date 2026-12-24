package jc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func capture(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		result := object{}
		var transfers []any
		rows := []any{}
		err := Stream(ctx, name+"-s", bytes.NewReader(b), func(r Record) error {
			item, ok := r.Data.(object)
			if !ok {
				return errors.New("unexpected stream record")
			}
			switch name {
			case "ping":
				if item["type"] == "summary" {
					result = item
					rename(result, "sent_bytes", "data_bytes")
					delete(result, "type")
					for _, key := range []string{"errors", "corrupted"} {
						if result[key] == nil {
							delete(result, key)
						}
					}
					return nil
				}
				delete(item, "destination_ip")
				delete(item, "sent_bytes")
				delete(item, "pattern")
				rename(item, "response_bytes", "bytes")
			case "rsync":
				summary := item["type"] == "summary"
				delete(item, "type")
				if summary {
					transfers = append(transfers, object{"summary": item, "files": rows})
					rows = []any{}
					return nil
				}
			}
			rows = append(rows, item)
			return nil
		}, func(opts *Options) { opts.buffered = true }, WithRaw(o.Raw), WithLocation(o.Location))
		if err != nil {
			return nil, err
		}
		switch name {
		case "ping":
			for _, line := range strings.Split(string(b), "\n") {
				if m := pingStart.FindStringSubmatch(line); m != nil {
					if host := strings.TrimSpace(m[1]); host != "" {
						result["destination"] = host
					}
				}
				if m := ping6Start.FindStringSubmatch(line); m != nil {
					result["source_ip"] = m[2]
				}
				if strings.HasPrefix(line, "--- ") && result["source_ip"] != nil {
					if f := strings.Fields(line); len(f) > 1 {
						result["destination"] = f[1]
					}
				}
			}
			result["responses"] = rows
			return result, nil
		case "rsync":
			if len(rows) > 0 || len(transfers) == 0 {
				transfers = append(transfers, object{"summary": object{}, "files": rows})
			}
			return transfers, nil
		}
		return rows, nil
	}
}

func clockData(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		text := strings.TrimSpace(string(b))
		switch name {
		case "uname":
			f := strings.Fields(text)
			if len(f) < 4 {
				return nil, errors.New("expected uname -a output")
			}
			r := object{"kernel_name": f[0], "node_name": f[1], "kernel_release": f[2]}
			end := len(f)
			if f[0] == "Linux" && end >= 5 {
				end--
				if strings.ContainsAny(f[end], "0123456789") {
					return nil, errors.New("expected uname -a output")
				}
				r["operating_system"] = f[end]
				r["processor"] = "unknown"
				r["hardware_platform"] = "unknown"
				if end >= 7 && (f[end-2] == f[end-3] || f[end-1] == f[end-2] || strings.HasPrefix(f[end-2], "arm")) {
					r["processor"] = f[end-1]
					r["hardware_platform"] = f[end-2]
					end -= 2
				}
			}
			r["machine"] = f[end-1]
			r["kernel_version"] = strings.Join(f[3:end-1], " ")
			return r, nil
		case "date":
			text = strings.Join(strings.Fields(text), " ")
			var ts time.Time
			var err error
			for _, layout := range []string{time.UnixDate, "Mon Jan 2 03:04:05 PM MST 2006", "Mon Jan 2 15:04:05 -0700 2006"} {
				ts, err = time.Parse(layout, text)
				if err == nil {
					break
				}
			}
			if err != nil {
				return nil, err
			}
			zone, _ := ts.Zone()
			aware := zone == "UTC" || zone == "GMT"
			r := calendar(ts, aware)
			r["timezone"] = zone
			r["timezone_aware"] = aware
			r["epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, o.Location).Unix()
			r["week_of_year"] = (ts.YearDay() + 6 - (int(ts.Weekday())+6)%7) / 7
			if aware {
				r["epoch_utc"] = ts.Unix()
			} else {
				r["epoch_utc"] = nil
				r["utc_offset"] = nil
			}
			return r, nil
		case "uptime":
			var row object
			err := streamTop(ctx, strings.NewReader("top - "+text), o, func(r Record) error { row, _ = r.Data.(object); return nil })
			if err != nil {
				return nil, err
			}
			if row == nil {
				return nil, errors.New("missing uptime")
			}
			if !o.Raw {
				row["time_second"] = nil
				for i, v := range strings.Split(asText(row["time"]), ":") {
					if i < 3 {
						row[[]string{"time_hour", "time_minute", "time_second"}[i]] = number(v, false)
					}
				}
			}
			return row, nil
		default:
			row := object{}
			for _, line := range strings.Split(text, "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				key := strings.ToLower(strings.Join(strings.Fields(k), "_"))
				if strings.HasSuffix(key, "dst_change") || key == "warning" || strings.HasPrefix(key, "dst_") && key != "dst_active" {
					break
				}
				v = strings.TrimSpace(v)
				row[key] = v
				if !o.Raw {
					if v == "yes" || v == "no" {
						row[key] = v == "yes"
					}
					switch key {
					case "packet_count", "version", "stratum":
						row[key] = number(v, false)
					case "offset", "delay", "jitter", "frequency":
						unit := strings.TrimLeft(v, "0123456789+-.")
						row[key+"_unit"] = unit
						row[key] = rate(strings.TrimSuffix(v, unit), false)
					}
					if key == "universal_time" {
						if ts, err := time.Parse("Mon 2006-01-02 15:04:05 MST", v); err == nil {
							row["epoch_utc"] = ts.Unix()
						}
					}
				}
			}
			return row, nil
		}
	}

}

var versionParts = regexp.MustCompile("[0-9]+|[a-z]+|[^0-9a-z.]+")

func versionText(ctx context.Context, b []byte, o Options) (any, error) {
	text := strings.TrimSpace(string(b))
	if versionPattern.MatchString(text) {
		v, err := parseVersion(ctx, b, o)
		if err != nil {
			return nil, err
		}
		row := v.(object)
		delete(row, "build")
		row["strict"] = true
		row["prerelease_num"] = nil
		return row, nil
	}
	parts := []any{}
	for _, part := range versionParts.FindAllString(text, -1) {
		parts = append(parts, number(part, o.Raw))
	}
	return object{"components": parts, "strict": false}, nil
}

var partitionHeader = regexp.MustCompile("^Disk (.+): (.+), ([0-9]+) bytes, ([0-9]+) sectors$")

func disks(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	var cols []string
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := strings.TrimSpace(line)
		if m := partitionHeader.FindStringSubmatch(strings.Replace(text, "Unpartitioned space ", "Disk ", 1)); m != nil {
			prefix := ""
			if strings.HasPrefix(text, "Unpartitioned") {
				prefix = "free_"
			}
			row = object{"disk": m[1], prefix + "disk_size": m[2], prefix + "bytes": number(m[3], o.Raw), prefix + "sectors": number(m[4], o.Raw)}
			cols = nil
			rows = append(rows, row)
			continue
		}
		if disk, ok := strings.CutPrefix(text, "# partition table of "); ok {
			row = object{"disk": disk}
			cols = nil
			rows = append(rows, row)
			continue
		}
		if strings.HasPrefix(text, "Disk ") && strings.Contains(text, " cylinders,") {
			f := strings.Fields(text)
			if len(f) >= 8 {
				row = object{"disk": strings.TrimSuffix(f[1], ":"), "cylinders": number(f[2], o.Raw), "heads": number(f[4], o.Raw), "sectors_per_track": number(f[6], o.Raw)}
				rows = append(rows, row)
				cols = nil
			}
			continue
		}
		if text == "" || row == nil {
			continue
		}
		k, v, _ := strings.Cut(text, ": ")
		f := strings.Fields(v)
		switch {
		case k == "Disk model":
			row["disk_model"] = strings.TrimSpace(v)
		case k == "Units" || k == "unit":
			row["units"] = v
		case k == "Disklabel type":
			row["disk_label_type"] = v
		case k == "Disk identifier":
			row["disk_identifier"] = v
		case strings.HasPrefix(k, "Sector size") && len(f) > 3:
			row["logical_sector_size"] = number(f[0], o.Raw)
			row["physical_sector_size"] = number(f[3], o.Raw)
		case strings.HasPrefix(k, "I/O size") && len(f) > 3:
			row["min_io_size"] = number(f[0], o.Raw)
			row["optimal_io_size"] = number(f[3], o.Raw)
		case strings.HasPrefix(text, "Device ") || strings.HasPrefix(text, "Start "):
			cols = strings.Fields(strings.ToLower(strings.ReplaceAll(text, "#", "")))
		case strings.HasPrefix(text, "/dev/") || len(cols) > 0 && cols[0] == "start" && text[0] >= '0' && text[0] <= '9':
			part := object{}
			if strings.Contains(text, " : ") {
				part["device"] = strings.TrimSpace(k)
				part["boot"] = false
				if o.Raw {
					part["boot"] = nil
				}
				for _, flag := range strings.Split(v, ",") {
					key, val, _ := strings.Cut(strings.TrimSpace(flag), "=")
					val = strings.TrimSpace(val)
					switch key {
					case "Id":
						part["id"] = val
					case "bootable":
						part["boot"] = true
						if o.Raw {
							part["boot"] = "*"
						}
					case "start", "size":
						part[key] = number(val, o.Raw)
					}
				}
			} else {
				values := strings.Fields(text)
				for _, col := range cols {
					if len(values) == 0 {
						return nil, errors.New("invalid sfdisk partition")
					}
					value := values[0]
					if col == "boot" {
						boot := value == "*"
						if o.Raw {
							part[col] = nil
							if boot {
								part[col] = "*"
							}
						} else {
							part[col] = boot
						}
						if !boot {
							continue
						}
					} else {
						switch col {
						case "type", "system":
							part[col] = strings.Join(values, " ")
						case "id", "device", "size":
							part[col] = value
						default:
							if o.Raw {
								part[col] = value
							} else {
								part[col] = raidNumber(strings.TrimRight(value, "+-"), false)
							}
						}
					}
					values = values[1:]
				}
			}
			list, _ := row["partitions"].([]any)
			row["partitions"] = append(list, part)
		}
	}
	return rows, nil
}

var bluetoothAddress = regexp.MustCompile("^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")

func simpleOutput(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		result := object{}
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			text := strings.TrimSpace(line)
			if text == "" {
				continue
			}
			f := strings.Fields(text)
			invalid := fmt.Errorf("invalid %s line %d", name, i+1)
			row := object{}
			switch name {
			case "cksum":
				if len(f) < 2 {
					return nil, invalid
				}
				row = object{"checksum": number(f[0], o.Raw), "blocks": number(f[1], o.Raw), "filename": nullable(strings.Join(f[2:], " "))}
			case "gpg":
				values := strings.Split(text, ":")
				schema := "type validity key_length pub_key_alg key_id creation_date expiration_date certsn_uidhash_trustinfo owner_trust user_id signature_class key_capabilities cert_fingerprint_other flag token_sn hash_alg curve_name compliance_flags last_update_date origin comment"
				switch values[0] {
				case "cfg":
					if len(values) < 3 {
						continue
					}
					row["type"] = "cfg"
					switch values[1] {
					case "group":
						row["group"] = values[2]
						if len(values) > 3 {
							row["members"] = values[3]
						}
					case "curve":
						row["curve_names"] = values[2]
					case "version", "pubkey", "cipher", "digest", "compress":
						row[values[1]] = values[2]
					default:
						break
					}
					if len(row) == 1 {
						break
					}
					rows = append(rows, row)
					continue
				case "pkd":
					schema = "type index bits value"
				case "spk":
					schema = "type subpacket_number hex_flags subpacket_length subpacket_data"
				case "tfs":
					schema = "type version validity signature_count encryption_count policy signature_first_seen signature_most_recent_seen encryption_first_done encryption_most_recent_done"
				case "tru":
					schema = "type staleness_reason trust_model trust_db_created trust_db_expires marginally_trusted_users completely_trusted_users cert_chain_max_depth"
				}
				for j, key := range strings.Fields(schema) {
					row[key] = nil
					if j < len(values) {
						row[key] = nullable(values[j])
					}
				}
			case "udevadm":
				k, v, ok := strings.Cut(text, ": ")
				if !ok {
					return nil, invalid
				}
				if k == "L" {
					result[k] = number(v, o.Raw)
					continue
				}
				if k == "S" {
					result[k] = append(entries(result[k]), v)
					continue
				}
				if k == "E" {
					if result[k] == nil {
						result[k] = object{}
					}
					key, value, _ := strings.Cut(v, "=")
					result[k].(object)[key] = value
				} else {
					result[k] = v
				}
				continue
			case "last":
				if f[0] == "wtmp" || f[0] == "btmp" {
					continue
				}
				if len(f) < 8 {
					return nil, invalid
				}
				row = object{"user": f[0], "tty": f[1], "hostname": f[2], "login": strings.Join(f[3:7], " ")}
				if len(f) >= 10 {
					row["logout"] = f[8]
					row["duration"] = strings.Trim(f[9], "()")
				}
			case "bluetoothctl":
				if f[0] != "Device" && f[0] != "Controller" {
					if len(rows) == 0 {
						continue
					}
					dev := obj(rows[len(rows)-1])
					k, v, ok := strings.Cut(text, ":")
					if !ok {
						continue
					}
					v = strings.TrimSpace(v)
					k = strings.ToLower(strings.ReplaceAll(k, " ", "_"))
					switch k {
					case "uuid":
						dev["uuids"] = append(entries(dev["uuids"]), v)
						continue
					case "legacypairing", "cablepairing":
						k = strings.TrimSuffix(k, "pairing") + "_pairing"
					case "powerstate":
						k = "power_state"
					case "discoverabletimeout":
						k = "discoverable_timeout"
					case "rssi", "txpower", "battery_percentage":
						if len(f) > 1 {
							dev[k] = number(strings.Trim(f[len(f)-1], "()"), false)
						}
						continue
					}
					if _, known := dev[k]; known {
						dev[k] = v
					}
					continue
				}
				if len(f) < 2 || !bluetoothAddress.MatchString(f[1]) {
					continue
				}
				title := strings.Join(f[2:], " ")
				if title == "not available" {
					continue
				}
				keys := "alias appearance class icon paired bonded trusted blocked connected legacy_pairing cable_pairing modalias"
				if f[0] == "Controller" {
					keys = "manufacturer version alias class powered power_state discoverable discoverable_timeout pairable modalias discovering"
					row["is_default"] = strings.HasSuffix(title, "[default]")
					title = strings.TrimSpace(strings.TrimSuffix(title, "[default]"))
				} else {
					row["rssi"] = 0
					row["txpower"] = 0
					row["battery_percentage"] = 0
				}
				for _, key := range strings.Fields(keys) {
					row[key] = ""
				}
				row["address"] = f[1]
				row["is_public"] = title == "(public)"
				row["is_random"] = title == "(random)"
				if title == "(public)" || title == "(random)" {
					title = ""
				}
				row["name"] = title
				row["uuids"] = []any{}
			case "hciconfig":
				if strings.HasPrefix(text, "hci") && len(f) >= 5 {
					row = object{"device": strings.TrimSuffix(f[0], ":"), "type": f[2], "bus": f[4]}
				} else {
					if len(rows) == 0 {
						return nil, invalid
					}
					dev := rows[len(rows)-1].(object)
					if f[0] == "BD" && len(f) >= 9 {
						dev["bd_address"] = f[2]
						for k, v := range map[string]string{"acl_mtu": f[5], "sco_mtu": f[8]} {
							size, count, _ := strings.Cut(v, ":")
							dev[k] = number(size, o.Raw)
							dev[k+"_packets"] = number(count, o.Raw)
						}
					} else if f[0] == "UP" || f[0] == "DOWN" {
						dev["state"] = f
					} else if f[0] == "RX" || f[0] == "TX" {
						for _, item := range f[1:] {
							if k, v, ok := strings.Cut(item, ":"); ok {
								dev[strings.ToLower(f[0])+"_"+k] = number(v, o.Raw)
							}
						}
					} else if k, v, ok := strings.Cut(text, ":"); ok {
						k = strings.ReplaceAll(strings.ToLower(k), " ", "_")
						v = strings.TrimSpace(v)
						switch k {
						case "features", "packet_type", "link_mode", "link_policy":
							dev[k] = strings.Fields(v)
						case "service_classes":
							if v == "Unspecified" && !o.Raw {
								dev[k] = nil
							} else {
								dev[k] = strings.Split(v, ", ")
							}
						case "hci_version", "lmp_version":
							a, b, _ := strings.Cut(v, "  ")
							dev[k] = a
							if label, n, ok := strings.Cut(strings.TrimSpace(b), ":"); ok {
								dev[k[:4]+strings.ToLower(label)] = strings.TrimSpace(n)
							}
						default:
							dev[k] = strings.Trim(v, "',")
						}
					}
					continue
				}
			case "lspci":
				k, v, ok := strings.Cut(text, ":")
				v = strings.TrimSpace(v)
				if !ok || !strings.HasSuffix(f[0], ":") {
					if len(f[0]) < 2 {
						return nil, invalid
					}
					row[f[0][:len(f[0])-1]] = strings.Join(f[1:], " ")
				} else {
					if k == "Slot" {
						result = object{}
						rows = append(rows, result)
						parts := strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == '.' })
						if len(parts) == 3 {
							parts = append([]string{"00"}, parts...)
						}
						if len(parts) != 4 {
							return nil, invalid
						}
						for j, key := range []string{"domain", "bus", "dev", "function"} {
							result[key] = parts[j]
							if !o.Raw {
								n, err := strconv.ParseInt(parts[j], 16, 64)
								if err != nil {
									return nil, err
								}
								result[key+"_int"] = n
							}
						}
					}
					key := fieldKey(k)
					switch key {
					case "class", "device", "vendor", "sdevice", "svendor":
						id := v
						if i := strings.LastIndex(v, " ["); i >= 0 && strings.HasSuffix(v, "]") {
							id = v[i+2 : len(v)-1]
						}
						if n, err := strconv.ParseUint(id, 16, 16); len(id) == 4 && err == nil {
							if id != v {
								result[key] = strings.TrimSuffix(v, " ["+id+"]")
							}
							result[key+"_id"] = id
							if !o.Raw {
								result[key+"_id_int"] = n
							}
							continue
						}
					case "progif":
						if n, err := strconv.ParseUint(v, 16, 8); err == nil && !o.Raw {
							result[key+"_int"] = n
						}
					}
					result[key] = v
					continue
				}
			}
			rows = append(rows, row)
		}
		if name == "udevadm" {
			return result, nil
		}
		return rows, nil
	}
}
