package jc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var dmiHeader = regexp.MustCompile("^Handle (0x[0-9a-fA-F]{4}), DMI type ([0-9]{1,3}), ([0-9]{1,3}) bytes")

func dmi(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row, values map[string]any
	quiet := !strings.Contains(string(b), "Handle ")
	var counts map[string]int
	key := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := strings.TrimSpace(line)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if m := dmiHeader.FindStringSubmatch(text); m != nil {
			counts = map[string]int{}
			values = map[string]any{}
			row = map[string]any{"handle": m[1], "type": number(m[2], o.Raw), "bytes": number(m[3], o.Raw), "values": values}
			rows = append(rows, row)
			key = ""
			continue
		}
		if strings.HasPrefix(line, "Handle ") && strings.HasSuffix(text, "bytes") {
			return nil, errors.New("invalid DMI handle")
		}
		if !strings.HasPrefix(line, "\t") && (quiet || row != nil && row["description"] != nil) {
			counts = map[string]int{}
			values = object{}
			next := object{"values": values}
			if !quiet {
				for _, k := range []string{"handle", "type", "bytes"} {
					next[k] = row[k]
				}
			}
			row = next
			rows = append(rows, row)
			key = ""
		}
		if row == nil {
			continue
		}
		if row["description"] == nil {
			row["description"] = text
			continue
		}
		if strings.HasPrefix(line, "\t\t") && key != "" {
			if v, ok := values[key].(string); ok && v != "" {
				key += "_data"
			}
			list, _ := values[key].([]string)
			values[key] = append(list, text)
			continue
		}
		if k, v, ok := strings.Cut(text, ":"); ok {
			key = strings.ToLower(strings.ReplaceAll(k, " ", "_"))
			counts[key]++
			if counts[key] > 1 {
				key += "_" + strconv.Itoa(counts[key])
			}
			values[key] = strings.TrimSpace(v)
		}
	}
	for _, v := range rows {
		if !o.Raw && len(obj(obj(v)["values"])) == 0 {
			obj(v)["values"] = nil
		}
	}
	return rows, nil
}
func pciIDs(ctx context.Context, b []byte, _ Options) (any, error) {
	vendors, classes := object{}, object{}
	inClasses := false
	var vendor, device map[string]any
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.HasPrefix(line, "C ") {
			inClasses = true
			line = line[2:]
		}
		if strings.HasPrefix(line, "#") || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, errors.New("invalid PCI entry")
		}
		key := "_" + fields[0]
		label := strings.Trim(strings.TrimPrefix(strings.TrimLeft(line, " \t"), fields[0]), " \t\r")
		switch {
		case strings.HasPrefix(line, "\t\t"):
			if inClasses && device != nil {
				device[key] = label
				continue
			}
			if device == nil || len(fields) < 3 {
				return nil, errors.New("missing PCI device")
			}
			if device[key] == nil {
				device[key] = object{}
			}
			obj(device[key])["_"+fields[1]] = object{"subsystem_name": strings.TrimLeft(strings.TrimPrefix(label, fields[1]), " \t")}
		case strings.HasPrefix(line, "\t"):
			if vendor == nil {
				return nil, errors.New("missing PCI vendor")
			}
			device = map[string]any{"device_name": label}
			if inClasses {
				device = object{"subclass_name": label}
			}
			vendor[key] = device
		default:
			vendor = map[string]any{"vendor_name": label}
			if inClasses {
				vendor = object{"class_name": label}
				classes[key] = vendor
			} else {
				vendors[key] = vendor
			}
			device = nil
		}
	}
	result := object{"vendors": vendors}
	if len(classes) > 0 {
		result["classes"] = classes
	}
	return result, nil
}

var dirRow = regexp.MustCompile("^([0-9/.-]+) +([0-9:]+(?: [AP]M)?) +([0-9,]+|<DIR>|<JUNCTION>|<SYMLINKD?>) +(.+)$")

func windowsDir(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	parent := ""
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		text := strings.TrimSpace(line)
		if strings.HasPrefix(text, "Directory of ") {
			parent = strings.TrimPrefix(text, "Directory of ")
			continue
		}
		m := dirRow.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		row := map[string]any{"parent": parent, "date": m[1], "time": m[2], "dir": strings.HasPrefix(m[3], "<") && m[3] != "<SYMLINK>", "filename": m[4], "size": m[3]}
		if strings.HasPrefix(m[3], "<") && m[3] != "<DIR>" {
			if j := strings.Index(m[4], " ["); j >= 0 && strings.HasSuffix(m[4], "]") {
				row["filename"] = m[4][:j]
				row["link_to"] = m[4][j+2 : len(m[4])-1]
			}
		}
		if m[3] == "<DIR>" {
			row["size"] = nil
		}
		if !o.Raw {
			row["size"] = number(strings.ReplaceAll(m[3], ",", ""), false)
			if strings.HasPrefix(m[3], "<") {
				row["size"] = nil
			}
			row["epoch"] = nil
			if t, err := time.ParseInLocation("01/02/2006 03:04 PM", m[1]+" "+m[2], o.Location); err == nil {
				row["epoch"] = t.Unix()
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func netrc(ctx context.Context, b []byte, _ Options) (any, error) {
	rows := []any{}
	var row map[string]any
	var f []string
	var macros = map[int][]string{}
	macro := -1
	for _, line := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if macro >= 0 {
			if strings.Trim(line, " \t") == "" {
				macro = -1
			} else {
				macros[macro] = append(macros[macro], line)
			}
			continue
		}
		var word strings.Builder
		quoted, escaped, started := false, false, false
		flush := func() {
			if started {
				f = append(f, word.String())
				word.Reset()
				started = false
			}
		}
		for _, c := range line {
			if !quoted && !escaped && c == '#' && !started {
				break
			}
			if !quoted && !escaped && (c == ' ' || c == '\t') {
				flush()
				continue
			}
			started = true
			switch {
			case escaped:
				word.WriteRune(c)
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				quoted = !quoted
			default:
				word.WriteRune(c)
			}
		}
		flush()
		if len(f) >= 2 && f[len(f)-2] == "macdef" {
			macro = len(f) - 2
			macros[macro] = []string{}
		}
	}
	for i := 0; i < len(f); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		k := f[i]
		if k == "machine" || k == "default" || k == "macdef" {
			row = map[string]any{"machine": "default", "login": nil, "password": nil, "account": nil, "macdef": nil, "definition": nil}
			rows = append(rows, row)
			if k == "macdef" {
				row["machine"] = nil
				row["definition"] = macros[i]
			}
			if k == "default" {
				continue
			}
		}
		i++
		if i == len(f) || row == nil {
			return nil, fmt.Errorf("invalid netrc field %d", i)
		}
		if _, ok := row[k]; !ok {
			return nil, errors.New("unknown netrc directive")
		}
		row[k] = f[i]
	}
	return rows, nil
}
