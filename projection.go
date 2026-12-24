package jc

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func obj(v any) object    { r, _ := v.(object); return r }
func entries(v any) []any { r, _ := v.([]any); return r }

var moduleKey = regexp.MustCompile("[^a-z0-9]+")

func ethernet(ctx context.Context, b []byte, o Options) (any, error) {
	row := object{}
	raw := o.Raw
	last := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "Settings for ") {
			row["name"] = strings.TrimSuffix(s[13:], ":")
			continue
		}
		k, v, ok := strings.Cut(s, ":")
		if !ok {
			if last == "current_message_level" {
				row[last] = append(entries(row[last]), s)
			} else if strings.HasSuffix(last, "link_modes") {
				old, _ := row[last].([]string)
				row[last] = append(old, strings.Fields(s)...)
			}
			continue
		}
		key := strings.Trim(moduleKey.ReplaceAllString(strings.ToLower(k), "_"), "_")
		last = key
		v = strings.TrimSpace(v)
		if row["name"] == nil {
			if key == "transceiver_type" || key == "option" {
				row[key] = append(entries(row[key]), v)
				continue
			}
			if !raw {
				units := strings.Split(v, " / ")
				converted := false
				for _, part := range units {
					f := strings.Fields(part)
					if len(f) == 3 && f[1] == "degrees" {
						f = []string{f[0], map[string]string{"C": "Celsius", "F": "Fahrenheit"}[f[2]]}
					}
					if len(f) != 2 || rate(f[0], false) == nil {
						continue
					}
					switch f[1] {
					case "mA", "mW", "dBm", "degrees", "C", "F", "V", "Celsius", "Fahrenheit":
						unit := strings.ToLower(f[1])
						if unit == "fahrenheit" {
							unit = "farenheit"
						}
						row[key+"_"+unit] = rate(f[0], false)
						converted = true
					}
				}
				if converted {
					continue
				}
			}
		}
		row[key] = v
		if raw && key != "current_message_level" && key != "supported_ports" && !strings.HasSuffix(key, "link_modes") && !strings.HasSuffix(key, "fec_modes") {
			continue
		}
		switch key {
		case "current_message_level":
			row[key] = []any{v}
		case "supported_ports", "supported_link_modes", "advertised_link_modes", "link_partner_advertised_link_modes", "supported_fec_modes", "advertised_fec_modes":
			row[key] = strings.Fields(strings.Trim(v, "[] "))
			if v == "Not reported" {
				row[key] = []string{}
			}
		case "supports_auto_negotiation", "advertised_auto_negotiation", "advertised_pause_frame_use":
			row[key] = v == "Yes"
		case "link_detected", "auto_negotiation":
			row[key] = v == "yes"
		case "speed":
			for unit, mul := range map[string]int64{"Mb/s": 1000000, "Gb/s": 1000000000, "Kb/s": 1000} {
				if s, ok := strings.CutSuffix(v, unit); ok {
					if n, err := strconv.ParseInt(s, 10, 64); err == nil {
						row["speed_bps"] = n * mul
					}
				}
			}
		}
	}
	return row, nil
}

func printers(ctx context.Context, b []byte, o Options) (any, error) {
	r := object{"printers": []any{}, "jobs": []any{}}
	byName := map[string]object{}
	var current object
	list := "reasons"
	selectPrinter := func(name string) {
		current = byName[name]
		if current == nil {
			current = fieldsWithDefaults("device accepting accepting_requests_since printing_job enabled_since disabled_since status", "members reasons")
			current["printer"] = name
			if !o.Raw {
				for _, key := range strings.Fields("enabled_since_epoch disabled_since_epoch accepting_requests_since_epoch") {
					current[key] = nil
				}
			}
			byName[name] = current
			r["printers"] = append(entries(r["printers"]), current)
		}
	}
	stamp := func(item object, key, v string) {
		item[key] = strings.TrimSuffix(v, " -")
		if o.Raw {
			return
		}
		item[key+"_epoch"] = nil
		for _, layout := range []string{time.ANSIC, "Mon 02 Jan 2006 03:04:05 PM MST"} {
			if ts, err := time.ParseInLocation(layout, asText(item[key]), o.Location); err == nil {
				item[key+"_epoch"] = ts.Unix()
				break
			}
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		if strings.HasPrefix(line, "\t") && current != nil {
			values := entries(current[list])
			if len(values) == 0 || values[len(values)-1] != s {
				current[list] = append(values, s)
			}
			continue
		}
		list = "reasons"
		switch {
		case strings.HasPrefix(s, "scheduler is "):
			r["scheduler_running"] = s == "scheduler is running"
			if o.Raw {
				r["scheduler_running"] = strings.TrimPrefix(s, "scheduler is ")
			}
		case strings.HasPrefix(s, "system default destination: "):
			r["default_destination"] = strings.TrimPrefix(s, "system default destination: ")
		case strings.HasPrefix(s, "members of class "):
			selectPrinter(strings.TrimSuffix(s[17:], ":"))
			list = "members"
		case strings.HasPrefix(s, "device for "):
			name, v, _ := strings.Cut(s[11:], ": ")
			selectPrinter(name)
			current["device"] = v
		case strings.Contains(s, "accepting requests since "):
			selectPrinter(f[0])
			current["accepting"] = !strings.Contains(s, " not accepting ")
			if o.Raw {
				current["accepting"] = strings.TrimSpace(strings.TrimPrefix(strings.Split(s, " requests since ")[0], f[0]))
			}
			_, v, _ := strings.Cut(s, "accepting requests since ")
			stamp(current, "accepting_requests_since", v)
		case f[0] == "printer" && len(f) >= 4:
			selectPrinter(f[1])
			_, v, _ := strings.Cut(s, " since ")
			key := "enabled_since"
			current["status"] = "idle"
			if f[2] == "disabled" {
				key = "disabled_since"
				current["status"] = "disabled"
			}
			if f[2] == "now" && len(f) > 4 {
				current["printing_job"] = strings.TrimSuffix(f[4], ".")
				current["status"] = "printing"
			}
			stamp(current, key, v)
		case len(f) > 3 && strings.Contains(f[0], "-"):
			job := object{"job": f[0], "printer": f[0][:strings.LastIndex(f[0], "-")], "user": f[1], "size": number(f[2], o.Raw)}
			stamp(job, "submitted", strings.Join(f[3:], " "))
			r["jobs"] = append(entries(r["jobs"]), job)
		}
	}
	return r, nil
}

var aclPerm = regexp.MustCompile("^[r-][w-][x-]$")
var aclEscape = regexp.MustCompile("\\\\(?:[0-7]{3}|\\\\)")

func aclEntries(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var attrs object
	unescape := func(s string) string {
		return aclEscape.ReplaceAllStringFunc(s, func(esc string) string {
			if len(esc) == 2 {
				return "\\"
			}

			n, _ := strconv.ParseUint(esc[1:], 8, 8)
			return string([]byte{byte(n)})
		})
	}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "# ") {
			k, v, _ := strings.Cut(line[2:], ": ")
			if k == "file" {
				attrs = object{"flags": nil}
			}
			if attrs != nil {
				if k == "file" {
					attrs[k] = strings.NewReplacer("\\\\", "\\", "\\012", "\n", "\\015", "\r").Replace(v)
				} else {
					attrs[k] = unescape(v)
				}
			}
			continue
		}
		if attrs == nil {
			continue
		}
		line, def := strings.CutPrefix(line, "default:")
		spec, eff := line, ""
		if i := strings.Index(line, "#effective:"); i > 0 && (line[i-1] == '\t' || line[i-1] == ' ') {
			spec, eff = line[:i], line[i+11:]
		}
		f := strings.Split(strings.TrimSpace(spec), ":")
		if len(f) != 3 || !aclPerm.MatchString(f[2]) {
			continue
		}
		row := object{"default": def, "type": f[0], "name": nullable(unescape(f[1])), "permissions": f[2], "effective": nullable(strings.TrimSpace(eff))}
		for k, v := range attrs {
			row[k] = v
		}
		rows = append(rows, row)
	}
	return rows, nil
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
			case "playback_channels":
				out[k] = strings.Split(v, " - ")
			case "capture_channels":
				if !raw {
					out["playback_channels"] = []string{}
				}
				continue
			case "limits":
				if len(f) == 4 {
					kind := "playback"
					out[k] = object{kind + "_min": number(f[1], raw), kind + "_max": number(f[3], raw)}
				}
			default:
				if len(f) == 0 {
					continue
				}
				if len(f) < 2 {
					out[k] = v
					continue
				}
				channel := object{"playback_value": number(f[1], raw)}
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
			return nil, errors.New("missing screen header")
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
		// xrandr indents properties with tabs. Space-indented entries belong to modes.
		if strings.HasPrefix(line, " ") && strings.HasSuffix(s, ":") {
			return nil, errors.New("invalid xrandr property indentation")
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
				if m[2] == "" {
					entry["boot_option_enabled"] = " "
				}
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
