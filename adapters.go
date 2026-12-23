package jc

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type object = map[string]any

func rename(row object, old, new string) {
	if v, ok := row[old]; ok {
		row[new] = v
		delete(row, old)
	}
}

func asText(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func trimmedFields(s string) string { return strings.Join(strings.Fields(s), " ") }

func adaptRows(name string, rows []any, raw bool, input []byte) any {
	switch name {
	case "amixer":
		return mixer(rows, raw)
	case "lpstat":
		return printers(rows, raw)
	case "xrandr":
		return display(rows, input)
	case "swapon":
		raw = false
	}
	for _, entry := range rows {
		row, ok := entry.(object)
		if !ok {
			continue
		}
		switch name {
		case "xprop":
			if p := obj(row["property"]); p != nil {
				delete(row, "property")
				delete(row, "lines")
				row["name"] = p["name"]
				row["type"] = p["type"]
				row["value"] = p["value"]
				if !raw {
					values := strings.Split(asText(p["value"]), ", ")
					for i, v := range values {
						values[i] = strings.Trim(v, "\"")
					}
					row["value"] = values
					row["properties"] = object{}
					row["message"] = asText(p["error"])
				}
			}
		case "debconf-show":
			pkg, key, _ := strings.Cut(asText(row["name"]), "/")
			row["packagename"] = pkg
			row["name"] = key
			row["asked"] = row["seen"] == true || row["seen"] == "*"
			delete(row, "seen")
		case "ps":
			if strings.Contains(strings.SplitN(string(input), "\n", 2)[0], "CMD") {
				rename(row, "command", "cmd")
			}
			if !raw {
				for _, k := range []string{"pid", "ppid", "uid", "gid", "vsz", "rss", "cpu", "mem"} {
					if s, ok := row[k].(string); ok {
						row[k] = decimal(s, false)
					}
				}
			}
		case "arp":
			rename(row, "device", "iface")
			rename(row, "flags", "flags_mask")
			if row["mask"] == nil {
				delete(row, "mask")
			}
		case "blkid":
			if tags, ok := row["tags"].([]any); ok {
				for _, tag := range tags {
					if pair, ok := tag.(object); ok {
						row[strings.ToLower(asText(pair["name"]))] = pair["value"]
					}
				}
				delete(row, "tags")
			}
		case "file":
			rename(row, "file", "filename")
		case "findmnt":
			if asText(row["tree_prefix"]) == "" {
				delete(row, "tree_prefix")
			}
		case "host":
			rename(row, "name", "hostname")
			if s, ok := row["address"].(string); ok {
				row["address"] = []string{s}
			}
		case "lsattr":
			if !raw {
				for _, c := range asText(row["attributes"]) {
					key := map[rune]string{'e': "extents", 'i': "immutable", 'a': "append_only", 'A': "no_atime", 'd': "no_dump", 's': "secure_deletion", 'u': "undeletable", 'c': "compressed"}[c]
					if key != "" {
						row[key] = true
					}
				}
				delete(row, "attributes")
			}
		case "lsblk":
			if strings.Contains(string(input[:min(len(input), 256)]), "MOUNTPOINTS") {
				points := []string{}
				if s := asText(row["mountpoint"]); s != "" {
					points = append(points, s)
				}
				row["mountpoints"] = points
				delete(row, "mountpoint")
			}
			if !raw {
				if s, ok := row["size"].(string); ok {
					row["size_bytes"] = dfBytes(s)
				}
			}
		case "lsmod":
			rename(row, "name", "module")
			rename(row, "used_by_count", "used")
			rename(row, "used_by", "by")
			if s, ok := row["by"].(string); ok {
				row["by"] = strings.Split(s, ",")
			}
		case "lsof":
			if !raw {
				for _, k := range []string{"node", "size_off"} {
					if s, ok := row[k].(string); ok {
						row[k] = number(s, false)
					}
				}
			}
		case "lsusb":
			for _, key := range []string{"bus", "device"} {
				if n, ok := row[key].(json.Number); ok {
					row[key] = fmt.Sprintf("%03s", n.String())
				}
			}
			row["id"] = asText(row["vendor_id"]) + ":" + asText(row["product_id"])
			delete(row, "vendor_id")
			delete(row, "product_id")
		case "netstat", "ss":
			if name == "netstat" {
				proto := asText(row["proto"])
				row["kind"] = "network"
				row["transport_protocol"] = strings.TrimSuffix(proto, "6")
				row["network_protocol"] = "ipv4"
				if strings.HasSuffix(proto, "6") {
					row["network_protocol"] = "ipv6"
				}
			}
			for _, k := range []string{"info", "process"} {
				if row[k] == nil {
					delete(row, k)
				}
			}
			if !raw {
				for _, key := range []string{"local_port", "peer_port", "foreign_port"} {
					if n, ok := number(asText(row[key]), false).(int64); ok {
						row[key+"_num"] = n
					}
				}
			}
		case "route":
			if !raw {
				var flags []string
				for _, flag := range asText(row["flags"]) {
					label := map[rune]string{'U': "UP", 'G': "GATEWAY", 'H': "HOST", 'D': "DYNAMIC", 'M': "MODIFIED", '!': "REJECT"}[flag]
					if label != "" {
						flags = append(flags, label)
					}
				}
				row["flags_pretty"] = flags
			}
		case "swapon":
			if !raw {
				for _, key := range []string{"size", "used"} {
					if s, ok := row[key].(string); ok {
						row[key] = dfBytes(strings.TrimSuffix(s, "B"))
					}
				}
			}
		case "systemctl":
			if row["marker"] == nil {
				delete(row, "marker")
			}
		case "wc":
			rename(row, "bytes", "characters")
		case "who":
			rename(row, "line", "tty")
			rename(row, "comment", "from")
			if !raw {
				if t, err := time.ParseInLocation("2006-01-02 15:04", asText(row["time"]), time.Local); err == nil {
					row["epoch"] = t.Unix()
				}
			}
		}
	}
	switch name {
	case "ldd":
		return []any{object{"file": nil, "dependencies": rows, "version_info": []any{}}}
	case "systeminfo":
		result := object{}
		for _, item := range rows {
			if r, ok := item.(object); ok {
				result[fieldKey(asText(r["name"]))] = r["value"]
			}
		}
		return result
	case "getfacl":
		result := []any{}
		for _, item := range rows {
			file, ok := item.(object)
			if !ok {
				return rows
			}
			attrs := object{"flags": nil}
			fields, _ := file["attributes"].([]any)
			for _, field := range fields {
				if f, ok := field.(object); ok {
					attrs[asText(f["name"])] = f["value"]
				}
			}
			entries, _ := file["entries"].([]any)
			for _, entry := range entries {
				r, ok := entry.(object)
				if !ok {
					continue
				}
				for k, v := range attrs {
					r[k] = v
				}
				r["name"] = nullable(asText(r["qualifier"]))
				delete(r, "qualifier")
				if r["effective"] == nil {
					r["effective"] = nil
				}
				if r["default"] == nil {
					r["default"] = false
				}
				result = append(result, r)
			}
		}
		return result
	}
	return rows
}

func adaptResult(name string, data any, raw bool, input []byte) any {
	if rows, ok := data.([]any); ok {
		return adaptRows(name, rows, raw, input)
	}
	row, ok := data.(object)
	if !ok {
		return data
	}
	switch name {
	case "zipinfo":
		return archiveListing(row, raw, input)
	case "ethtool":
		return ethernet(row, raw)
	case "dig":
		return dnsReplies(row, raw)
	case "id":
		if raw {
			for _, k := range []string{"gid", "uid", "groups"} {
				s, ok := row[k].(string)
				if !ok {
					continue
				}
				values := []any{}
				for _, part := range strings.Split(s, ",") {
					id, name, _ := strings.Cut(part, "(")
					values = append(values, object{"id": id, "name": strings.TrimSuffix(name, ")")})
				}
				if k == "groups" {
					row[k] = values
				} else {
					row[k] = values[0]
				}
			}
			if row["context"] == nil {
				delete(row, "context")
			}
		}
	case "efibootmgr":
		settings, _ := row["settings"].(object)
		timeout := asText(settings["Timeout"])
		if !raw {
			timeout = strings.TrimSuffix(timeout, " seconds")
		}
		options := []any{}
		entries, _ := row["entries"].([]any)
		for _, e := range entries {
			if entry, ok := e.(object); ok {
				options = append(options, object{"boot_option_reference": "Boot" + asText(entry["boot_number"]), "display_name": entry["name"], "boot_option_enabled": entry["active"]})
			}
		}
		return object{"boot_current": settings["BootCurrent"], "timeout_seconds": number(timeout, raw), "boot_order": settings["BootOrder"], "boot_options": options}
	case "w":
		if users, ok := row["users"].([]any); ok {
			return users
		}
	case "proc":
		rename(row, "idle_seconds", "idle_time")
		rename(row, "uptime_seconds", "up_time")
	case "chage", "tune2fs":
		result := object{}
		if name == "tune2fs" {
			first, _, _ := strings.Cut(string(input), "\n")
			if strings.HasPrefix(first, "tune2fs ") {
				result["version"] = strings.TrimSpace(first[8:])
			}
		}
		for key, value := range row {
			k := fieldKey(key)
			switch k {
			case "last_password_change":
				k = "password_last_changed"
			case "minimum_number_of_days_between_password_change":
				k = "min_days_between_password_change"
			case "maximum_number_of_days_between_password_change":
				k = "max_days_between_password_change"
			case "number_of_days_of_warning_before_password_expires":
				k = "warning_days_before_password_expires"
			}
			if s, ok := value.(string); ok {
				value = number(s, raw)
			}
			result[k] = value
		}
		return result
	case "tracepath":
		summary, _ := row["summary"].(object)
		result := object{"pmtu": summary["pmtu"], "forward_hops": summary["hops"], "return_hops": summary["back"], "hops": row["hops"]}
		hops, _ := row["hops"].([]any)
		for _, item := range hops {
			if h, ok := item.(object); ok {
				rename(h, "hop", "ttl")
				rename(h, "time_ms", "reply_ms")
				h["guess"] = false
				h["reached"] = h["note"] == "reached"
				delete(h, "note")
				if h["pmtu"] == nil {
					h["pmtu"] = nil
				}
				if h["asymmetric_difference"] == nil {
					h["asymmetric_difference"] = nil
				}
			}
		}
		return result
	}
	return data
}
