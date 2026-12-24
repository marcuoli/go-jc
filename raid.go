package jc

import (
	"context"
	"strconv"
	"strings"
	"time"
)

func raidNumber(s string, raw bool) any {
	if raw {
		return s
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return nil
	}
	return n
}

func raidMember(line, header string, raw bool) object {
	f := strings.Fields(line)
	if len(f) < 4 {
		return nil
	}
	if strings.Contains(header, "RefNo") {
		row := object{"Number": raidNumber(f[0], raw), "RefNo": f[1], "Size": f[2], "Device": nil, "Type/State": f[len(f)-1]}
		if len(f) > 4 {
			row["Device"] = f[3]
		}
		return row
	}
	// Examine output has a second index. Raw mode retains its original spacing.
	if f[0] == "this" || len(f) > 4 && f[1] == f[0] && strings.Trim(f[4], "0123456789") == "" {
		if raw {
			tail := strings.TrimSpace(line[len(f[0]):])
			f[1] = line[:len(line)-len(tail)+len(f[1])]
		} else if f[0] != "this" {
			f[1] = f[0] + f[1]
		}
		f = f[1:]
	} else if len(f) > 4 && f[1] == f[0] && strings.Trim(f[4], "0123456789") == "" {
		f[1] = f[0] + f[1]
		f = f[1:]
	}
	if len(f) < 4 {
		return nil
	}
	row := object{"number": raidNumber(f[0], raw), "major": raidNumber(f[1], raw), "minor": raidNumber(f[2], raw), "raid_device": raidNumber(f[3], raw), "device": nil}
	tail := f[4:]
	if len(tail) > 0 && strings.HasPrefix(tail[len(tail)-1], "/") {
		row["device"] = tail[len(tail)-1]
		tail = tail[:len(tail)-1]
	}
	if strings.Contains(header, "State") {
		if raw {
			row["state"] = strings.Join(tail, " ")
		} else {
			row["state"] = tail
		}
	}
	return row
}

func parseRAID(ctx context.Context, b []byte, o Options) (any, error) {
	if !strings.HasPrefix(strings.TrimSpace(string(b)), "/") {
		return adminFields("mdadm")(ctx, b, o)
	}
	r := object{}
	table := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" || strings.HasPrefix(s, "(") {
			continue
		}
		if strings.HasPrefix(s, "Number ") {
			table = s
			r["device_table"] = []any{}
			continue
		}
		if table != "" {
			if member := raidMember(s, table, o.Raw); member != nil {
				r["device_table"] = append(r["device_table"].([]any), member)
			}
			continue
		}
		if strings.HasPrefix(s, "/") && strings.HasSuffix(s, ":") {
			r["device"] = strings.TrimSuffix(s, ":")
			continue
		}
		key, v, ok := strings.Cut(s, " : ")
		if !ok {
			continue
		}
		key = strings.TrimSuffix(strings.ReplaceAll(fieldKey(key), "[", "_"), "]")
		v = strings.TrimSpace(v)
		r[key] = v
		if o.Raw {
			continue
		}
		first, _, _ := strings.Cut(v, " ")
		switch key {
		case "physical_disks", "virtual_disks", "raid_devices", "total_devices", "active_devices", "spare_devices", "working_devices", "failed_devices", "preferred_minor", "data_offset", "super_offset":
			r[key] = raidNumber(first, false)
		case "array_size", "avail_dev_size", "used_dev_size", "chunk_size":
			r[key+"_num"] = raidNumber(strings.TrimRight(first, "KMG"), false)
		case "creation_time", "update_time":
			if stamp, e := time.ParseInLocation(time.ANSIC, v, o.Location); e == nil {
				r[key+"_epoch"] = stamp.Unix()
			}
		case "unused_space":
			for _, f := range strings.Fields(v) {
				if k, n, ok := strings.Cut(f, "="); ok {
					r[key+"_"+k] = raidNumber(n, false)
				}
			}
		case "name", "uuid":
			r[key+"_val"] = first
			if _, host, ok := strings.Cut(v, "local to host "); ok {
				r["homehost"] = strings.TrimSuffix(host, ")")
			}
		case "state":
			r["state_list"] = strings.Split(v, ", ")
		case "flags":
			r["flag_list"] = strings.Fields(v)
		case "array_state":
			states := []string{}
			for _, code := range first {
				states = append(states, map[rune]string{'A': "active", '.': "missing", 'R': "replacing"}[code])
			}
			r["array_state_list"] = states
		case "events":
			if maj, min, ok := strings.Cut(v, "."); ok {
				r["events_maj"], r["events_min"] = raidNumber(maj, false), raidNumber(min, false)
			} else {
				r["events_num"] = raidNumber(v, false)
			}
		case "checksum":
			r["checksum_val"], r["checksum_state"], _ = strings.Cut(v, " - ")
		case "check_status", "resync_status", "rebuild_status":
			r[key+"_percent"] = raidNumber(strings.TrimSuffix(first, "%"), false)
		case "member_arrays":
			r["member_arrays_list"] = strings.Fields(v)
		case "container":
			if dev, member, ok := strings.Cut(v, ", member "); ok {
				r["container_dev"] = dev
				r["container_member"] = raidNumber(member, false)
			}
		}
	}
	return r, nil
}
