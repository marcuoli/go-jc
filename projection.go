package jc

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

func obj(v any) object    { r, _ := v.(object); return r }
func entries(v any) []any { r, _ := v.([]any); return r }

func dnsReplies(data object, raw bool) any {
	rows := []any{}
	for _, item := range entries(data["replies"]) {
		reply := obj(item)
		header := obj(reply["header"])
		if header == nil {
			continue
		}
		row := object{"id": header["id"], "opcode": header["opcode"], "status": header["status"], "flags": header["flags"]}
		if raw {
			row["flags"] = strings.Fields(asText(header["flags"]))
		}
		for _, k := range []string{"question", "answer", "authority", "additional"} {
			key := k
			if k == "question" {
				key = "query"
			}
			row[key+"_num"] = header[k+"_count"]
			source := k
			if k == "answer" {
				source = "answers"
			}
			if records := entries(reply[source]); len(records) > 0 {
				if k == "question" {
					row[k] = records[0]
				} else {
					row[k] = records
				}
			}
		}
		stats := obj(reply["statistics"])
		if stats != nil {
			row["rcvd"] = stats["message_size"]
			row["query_time"] = stats["query_time_ms"]
			if raw && row["query_time"] != nil {
				row["query_time"] = asText(row["query_time"]) + " msec"
			}
			if host := asText(stats["server_name"]); host != "" {
				row["server"] = asText(stats["server"]) + "(" + host + ")"
			} else {
				row["server"] = stats["server"]
			}
			row["when"] = stats["when"]
			if !raw {
				if ts, err := time.Parse(time.UnixDate, asText(stats["when"])); err == nil {
					row["when_epoch"] = localEpoch(ts)
					row["when_epoch_utc"] = ts.Unix()
				}
			}
		}
		rows = append(rows, row)
	}
	return rows
}
func ethernet(data object, raw bool) any {
	row := object{"name": obj(data["interface"])["name"]}
	for k, v := range obj(data["settings"]) {
		key := fieldKey(k)
		row[key] = v
		if raw {
			continue
		}
		switch key {
		case "link_detected", "auto_negotiation":
			row[key] = v == "yes"
		case "speed":
			for unit, mul := range map[string]int64{"Mb/s": 1000000, "Gb/s": 1000000000, "Kb/s": 1000} {
				if s, ok := strings.CutSuffix(asText(v), unit); ok {
					if n, err := strconv.ParseInt(s, 10, 64); err == nil {
						row["speed_bps"] = n * mul
					}
				}
			}
		}
	}
	return row
}

func printers(rows []any, raw bool) any {
	devices := []any{}
	for _, item := range rows {
		r := obj(item)
		printer := fieldsWithDefaults("device accepting accepting_requests_since printing_job enabled_since disabled_since", "members reasons")
		printer["printer"] = r["printer"]
		printer["status"] = r["state"]
		when := "disabled_since"
		if r["enabled"] == true || r["enabled"] == "enabled" {
			when = "enabled_since"
		}
		printer[when] = r["since"]
		if !raw {
			for _, key := range []string{"accepting_requests_since", "enabled_since", "disabled_since"} {
				printer[key+"_epoch"] = nil
				if ts, err := time.ParseInLocation(time.ANSIC, asText(printer[key]), time.Local); err == nil {
					printer[key+"_epoch"] = ts.Unix()
				}
			}
		}
		devices = append(devices, printer)
	}
	return object{"printers": devices, "jobs": []any{}}
}

func mixer(rows []any, raw bool) any {
	result := []any{}
	for _, item := range rows {
		r := obj(item)
		out := object{"control_name": obj(r["control"])["name"]}
		for _, setting := range entries(r["settings"]) {
			entry := obj(setting)
			k := fieldKey(asText(entry["name"]))
			v := asText(entry["value"])
			f := strings.Fields(v)
			switch k {
			case "capabilities":
				out[k] = f
			case "playback_channels", "capture_channels":
				out[k] = strings.Split(v, " - ")
			case "limits":
				if len(f) == 4 {
					kind := strings.ToLower(f[0])
					out[k] = object{kind + "_min": number(f[1], raw), kind + "_max": number(f[3], raw)}
				}
			default:
				if len(f) < 2 {
					out[k] = v
					continue
				}
				channel := object{strings.ToLower(f[0]) + "_value": number(f[1], raw)}
				for _, word := range f[2:] {
					word = strings.ToLower(strings.Trim(word, "[]"))
					switch {
					case strings.HasSuffix(word, "%"):
						channel["percentage"] = word
						if !raw {
							channel["percentage"] = number(strings.TrimSuffix(word, "%"), false)
						}
					case strings.HasSuffix(word, "db"):
						channel["db"] = word
						if !raw {
							channel["db"] = rate(strings.TrimSuffix(word, "db"), false)
						}
					case word == "on" || word == "off":
						channel["status"] = word
						if !raw {
							channel["status"] = word == "on"
						}
					}
				}
				out[k] = channel
			}
		}
		result = append(result, out)
	}
	if len(result) == 1 {
		return result[0]
	}
	return result
}

var screenPattern = regexp.MustCompile("Screen ([0-9]+): minimum ([0-9]+) x ([0-9]+), current ([0-9]+) x ([0-9]+), maximum ([0-9]+) x ([0-9]+)")
var geometry = regexp.MustCompile("([0-9]+)x([0-9]+)([+-][0-9]+)([+-][0-9]+)")

func display(rows []any, input []byte) any {
	header := screenPattern.FindSubmatch(input)
	if header == nil {
		return rows
	}
	screen := object{}
	for i, k := range strings.Fields("screen_number minimum_width minimum_height current_width current_height maximum_width maximum_height") {
		screen[k] = number(string(header[i+1]), false)
	}
	devices := []any{}
	for _, item := range rows {
		r := obj(item)
		out := obj(r["output"])
		if out == nil {
			continue
		}
		device := object{"props": object{}, "is_connected": out["status"] == "connected", "is_primary": out["primary"] == true, "device_name": out["name"], "rotation": "normal", "reflection": "normal", "dimension_width": out["width_mm"], "dimension_height": out["height_mm"]}
		if m := geometry.FindStringSubmatch(asText(out["geometry"])); m != nil {
			for i, k := range strings.Fields("resolution_width resolution_height offset_width offset_height") {
				device[k] = number(m[i+1], false)
			}
		}
		modes := []any{}
		for _, mode := range entries(r["modes"]) {
			m := obj(mode)
			w, h, _ := strings.Cut(asText(m["mode"]), "x")
			frequencies := []any{}
			for _, v := range entries(m["rates"]) {
				s := asText(v)
				frequencies = append(frequencies, object{"frequency": rate(strings.TrimRight(s, "*+"), false), "is_current": strings.Contains(s, "*"), "is_preferred": strings.Contains(s, "+")})
			}
			modes = append(modes, object{"resolution_width": number(w, false), "resolution_height": number(h, false), "is_high_resolution": false, "frequencies": frequencies})
		}
		device["resolution_modes"] = modes
		devices = append(devices, device)
	}
	screen["devices"] = devices
	return object{"screens": []any{screen}}
}

var zipSummary = regexp.MustCompile("([0-9]+) files?, ([0-9]+) bytes uncompressed, ([0-9]+) bytes compressed: +([-0-9.]+)%")

func archiveListing(data object, raw bool, input []byte) any {
	meta := obj(data["archive"])
	files := entries(data["members"])
	row := object{"archive": meta["name"], "size": meta["size"], "size_unit": "bytes", "number_entries": meta["entries"], "files": files}
	for _, file := range files {
		f := obj(file)
		for k, to := range map[string]string{"mode": "flags", "version": "zipversion", "os": "zipunder", "size": "filesize", "attributes": "type", "name": "filename"} {
			rename(f, k, to)
		}
	}
	if m := zipSummary.FindSubmatch(input); m != nil {
		for i, k := range strings.Fields("number_files bytes_uncompressed bytes_compressed") {
			row[k] = number(string(m[i+1]), raw)
		}
		row["percent_compressed"] = rate(string(m[4]), raw)
	}
	return []any{row}
}
