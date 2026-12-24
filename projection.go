package jc

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func obj(v any) object    { r, _ := v.(object); return r }
func entries(v any) []any { r, _ := v.([]any); return r }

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

var dimensions = regexp.MustCompile("([0-9]+)mm x ([0-9]+)mm")
var displayMode = regexp.MustCompile("^([0-9]+)x([0-9]+)(i?)$")

func display(ctx context.Context, b []byte, o Options) (any, error) {
	screens := []any{}
	var screen, device, props object
	property := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if header := screenPattern.FindStringSubmatch(s); header != nil {
			screen = object{"devices": []any{}}
			for i, k := range strings.Fields("screen_number minimum_width minimum_height current_width current_height maximum_width maximum_height") {
				screen[k] = number(header[i+1], false)
			}
			screens = append(screens, screen)
			device = nil
			continue
		}
		if screen == nil {
			continue
		}
		f := strings.Fields(s)
		if len(f) > 1 && (f[1] == "connected" || f[1] == "disconnected") {
			props = object{}
			property = ""
			device = object{"props": props, "is_connected": f[1] == "connected", "is_primary": len(f) > 2 && f[2] == "primary", "device_name": f[0], "rotation": "normal", "reflection": "normal", "resolution_modes": []any{}}
			prefix, _, _ := strings.Cut(s, "(")
			if m := geometry.FindStringSubmatch(prefix); m != nil {
				for i, k := range strings.Fields("resolution_width resolution_height offset_width offset_height") {
					device[k] = number(m[i+1], false)
				}
			}
			for _, v := range strings.Fields(prefix) {
				switch v {
				case "left", "right", "inverted":
					device["rotation"] = v
				case "x", "y":
					device["reflection"] = v
				}
			}
			if m := dimensions.FindStringSubmatch(s); m != nil {
				device["dimension_width"] = number(m[1], false)
				device["dimension_height"] = number(m[2], false)
			}
			screen["devices"] = append(entries(screen["devices"]), device)
			continue
		}
		if device == nil {
			continue
		}
		if strings.HasPrefix(line, "\t") {
			v := strings.TrimSpace(line)
			if !strings.HasPrefix(line, "\t\t") {
				k, val, ok := strings.Cut(strings.TrimLeft(line, "\t"), ":")
				if !ok {
					continue
				}
				property = k
				props[k] = []any{}
				v = strings.TrimPrefix(val, " ")
			}
			if v != "" && property != "" {
				props[property] = append(entries(props[property]), v)
			}
			continue
		}
		m := displayMode.FindStringSubmatch(f[0])
		if m == nil {
			continue
		}
		freq := []any{}
		for _, val := range f[1:] {
			if val == "+" && len(freq) > 0 {
				obj(freq[len(freq)-1])["is_preferred"] = true
				continue
			}
			n := rate(strings.TrimSuffix(strings.TrimRight(val, "*+"), "MHz"), false)
			if n == nil {
				continue
			}
			freq = append(freq, object{"frequency": n, "is_current": strings.Contains(val, "*"), "is_preferred": strings.Contains(val, "+")})
		}
		device["resolution_modes"] = append(entries(device["resolution_modes"]), object{"resolution_width": number(m[1], false), "resolution_height": number(m[2], false), "is_high_resolution": m[3] == "i", "frequencies": freq})
	}
	for _, scr := range screens {
		for _, dev := range entries(obj(scr)["devices"]) {
			p := obj(obj(dev)["props"])
			var block strings.Builder
			for _, part := range entries(p["EDID"]) {
				block.WriteString(part.(string))
				if block.Len() >= 256 {
					break
				}
			}
			if block.Len() < 256 {
				continue
			}
			data, err := hex.DecodeString(block.String()[:256])
			if err != nil || string(data[:8]) != "\x00\xff\xff\xff\xff\xff\xff\x00" {
				continue
			}
			var sum byte
			for _, v := range data {
				sum += v
			}
			if sum != 0 {
				continue
			}
			model := object{"name": "Generic", "product_id": strconv.Itoa(int(binary.LittleEndian.Uint16(data[10:]))), "serial_number": strconv.FormatUint(uint64(binary.LittleEndian.Uint32(data[12:])), 10)}
			// The base EDID block has four 18-byte descriptors.
			for i := 54; i < 126; i += 18 {
				if data[i] == 0 && data[i+1] == 0 && data[i+3] == 0xfc {
					model["name"] = strings.Trim(string(data[i+5:i+18]), " \n\x00")
				}
			}
			p["EdidModel"] = model
		}
	}
	return object{"screens": screens}, nil
}

var bootLabel = regexp.MustCompile("^(Boot[0-9A-Fa-f]{4})([*]?) +(.+)$")

func efiBoot(ctx context.Context, b []byte, o Options) (any, error) {
	r := object{"boot_options": []any{}}
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if m := bootLabel.FindStringSubmatch(s); m != nil {
			label, path, hasPath := strings.Cut(m[3], "\t")
			entry := object{"boot_option_reference": m[1], "display_name": label, "boot_option_enabled": m[2] == "*"}
			if o.Raw {
				entry["boot_option_enabled"] = m[2]
			}
			if hasPath {
				entry["uefi_device_path"] = path
			}
			r["boot_options"] = append(entries(r["boot_options"]), entry)
			continue
		}
		key, v, _ := strings.Cut(s, ": ")
		switch key {
		case "BootOrder":
			r["boot_order"] = strings.Split(v, ",")
			if o.Raw {
				r["boot_order"] = v
			}
		case "BootCurrent":
			r["boot_current"] = v
		case "Timeout":
			if !o.Raw {
				v = strings.TrimSuffix(v, " seconds")
			}
			r["timeout_seconds"] = number(v, o.Raw)
		case "MirroredPercentageAbove4G":
			r["mirrored_percentage_above_4g"] = rate(v, o.Raw)
		case "MirrorMemoryBelow4GB":
			r["mirror_memory_below_4gb"] = v
			if !o.Raw {
				r["mirror_memory_below_4gb"] = v == "true"
			}
		}
	}
	return r, nil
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
	for _, k := range strings.Fields("number_files bytes_uncompressed bytes_compressed percent_compressed") {
		row[k] = nil
	}
	if m := zipSummary.FindSubmatch(input); m != nil {
		for i, k := range strings.Fields("number_files bytes_uncompressed bytes_compressed") {
			row[k] = number(string(m[i+1]), raw)
		}
		row["percent_compressed"] = rate(string(m[4]), raw)
	}
	return []any{row}
}
