package jc

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var nmText = regexp.MustCompile("^(\\S+) \\((.*)\\)$")
var nmSpace = regexp.MustCompile("\\S+")

func nmKey(s string) string {
	return strings.TrimPrefix(fieldKey(strings.NewReplacer(".", " ", "[", " ", "]", "").Replace(s)), "general_")
}
func nmValue(row object, k, v string, raw bool) {
	if v == `""` {
		v = ""
	}
	if v == "--" {
		row[k] = nil
		return
	}
	if m := nmText.FindStringSubmatch(v); m != nil {
		v = m[1]
		row[k+"_text"] = m[2]
	}
	switch {
	case strings.HasPrefix(k, "ip4_route_") || strings.HasPrefix(k, "ip6_route_"):
		route := object{}
		for _, p := range strings.Split(v, ",") {
			a, b, ok := strings.Cut(p, "=")
			if ok {
				route[strings.TrimSpace(a)] = number(strings.TrimSpace(b), raw)
			}
		}
		row[k] = route
	case strings.HasPrefix(k, "dhcp") && strings.Contains(k, "_option_"):
		a, b, _ := strings.Cut(v, "=")
		row[k] = object{"name": strings.TrimSpace(a), "value": number(strings.TrimSpace(b), raw)}
	case k == "team_config" || k == "team_port_config":
		var data any
		decoder := json.NewDecoder(strings.NewReader(v))
		decoder.UseNumber()
		if json.Valid([]byte(v)) && decoder.Decode(&data) == nil {
			row[k] = data
		} else {
			row[k] = v
		}
	default:
		row[k] = number(v, raw)
	}
}
func parseNM(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	lines := strings.Split(strings.TrimRight(string(b), "\r\n"), "\n")
	var row object
	header := lines[0]
	if strings.Contains(header, ": connected to ") {
		return nil, fmt.Errorf("use the device, connection, or general subcommand in nmcli")
	}
	detail := strings.Contains(header, ":")
	positions := nmSpace.FindAllStringIndex(header, -1)
	for i := 0; i < len(lines); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !detail {
			if i == 0 {
				continue
			}
			if strings.HasPrefix(header, "PERMISSION") {
				if row == nil {
					row = object{}
					rows = append(rows, row)
				}
				if f := strings.Fields(line); len(f) > 1 {
					row[nmKey(f[0])] = f[1]
				}
				continue
			}
			row = object{}
			rows = append(rows, row)
			for j, m := range positions {
				end := len(line)
				if j+1 < len(positions) {
					end = min(end, positions[j+1][0])
				}
				nmValue(row, nmKey(header[m[0]:m[1]]), strings.TrimSpace(line[min(m[0], end):end]), o.Raw)
			}
			continue
		}
		if strings.Contains(line, "\\:") {
			if f := colonFields(line); len(f) == 9 {
				wifi := object{}
				for j, k := range strings.Fields("in_use bssid ssid mode chan rate signal bars security") {
					v := f[j]
					if k != "ssid" {
						v = strings.TrimSpace(v)
					}
					wifi[k] = v
					if k != "ssid" && v == "--" {
						wifi[k] = nil
					}
					if k == "chan" || k == "signal" {
						wifi[k] = number(v, o.Raw)
					}
				}
				rows = append(rows, wifi)
				continue
			}
		}
		key, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k := nmKey(key)
		if row == nil || k == "device" || k == "connection_id" {
			row = object{}
			rows = append(rows, row)
		}
		v = strings.TrimSpace(v)
		if k == "team_config" || k == "team_port_config" {
			start := i
			for i+1 < len(lines) && (strings.TrimSpace(lines[i+1]) == "" || strings.HasPrefix(lines[i+1], " ") || strings.HasPrefix(lines[i+1], "\t") || strings.HasPrefix(lines[i+1], "}")) {
				i++
			}
			if i > start {
				v = strings.TrimSpace(v + "\n" + strings.Join(lines[start+1:i+1], "\n"))
			}
		}
		nmValue(row, k, v, o.Raw)
	}
	return rows, nil
}
