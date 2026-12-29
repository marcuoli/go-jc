package jc

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/mail"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
)

func finiteValues(v any) any {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil
		}
	case []any:
		for i, value := range x {
			x[i] = finiteValues(value)
		}
	case map[string]any:
		for k, value := range x {
			x[k] = finiteValues(value)
		}
	}
	return v
}

// jc stores fractional seconds at microsecond precision and rounds epoch
// seconds to the nearest even integer at a tie, including before 1970.
func documentTimestamp(row object, key string, t time.Time, iso string) {
	sec := t.Unix()
	us := t.Nanosecond() / 1000
	if us > 500000 || us == 500000 && sec%2 != 0 {
		sec++
	}
	row[key] = sec
	if _, exists := row[key+"_iso"]; !exists {
		row[key+"_iso"] = iso
	}
}

func documentISO(t time.Time, offset bool) string {
	layout := "2006-01-02T15:04:05"
	if t.Nanosecond() >= 1000 {
		layout += ".000000"
	}
	if offset {
		layout += "-07:00"
	}
	return t.Format(layout)
}

func tomlDates(value any, loc *time.Location) any {
	switch v := value.(type) {
	case []any:
		for i, item := range v {
			v[i] = tomlDates(item, loc)
		}
	case map[string]any:
		for key, item := range v {
			switch t := item.(type) {
			case time.Time:
				documentTimestamp(v, key, t, documentISO(t, true))
			case toml.LocalDateTime:
				documentTimestamp(v, key, t.AsTime(loc), documentISO(t.AsTime(time.UTC), false))
			default:
				v[key] = tomlDates(item, loc)
			}
		}
	case time.Time:
		return documentISO(v, true)
	case toml.LocalDateTime:
		return documentISO(v.AsTime(time.UTC), false)
	case toml.LocalTime:
		v.Precision = 0
		v.Nanosecond = v.Nanosecond / 1000 * 1000
		if v.Nanosecond != 0 {
			v.Precision = 6
		}
		return v.String()
	}
	return value
}

func parseTOML(_ context.Context, b []byte, o Options) (any, error) {
	var v map[string]any
	if err := toml.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	tomlDates(v, o.Location)
	if o.nullNonFinite {
		finiteValues(v)
	}
	// TOML allows nan and infinities, which have no JSON representation.
	if _, err := json.Marshal(v); err != nil {
		return nil, fmt.Errorf("TOML document: %w", err)
	}
	return v, nil
}

// Read literal attribute defaults only. Never fetch external DTDs or expand entities.
var xmlDefaults = regexp.MustCompile(`(?s)<!ATTLIST\s+([^\s>]+)\s+([^>]+)>`)
var xmlAttribute = regexp.MustCompile(`([^\s]+)\s+(?:\([^)]*\)|\w+)\s+(?:#FIXED\s+)?(?:"([^"]*)"|'([^']*)')`)

func parseXML(ctx context.Context, b []byte, o Options) (any, error) {
	d := xml.NewDecoder(contextReader{ctx, bytes.NewReader(b)})
	prefix := "@"
	if o.Raw {
		prefix = "_"
	}
	type element struct {
		name   string
		fields map[string]any
		text   strings.Builder
	}
	root := &element{fields: map[string]any{}}
	stack := []*element{root}
	hasRoot := false
	defaults := map[string]object{}
	for {
		tok, err := d.Token()
		if err == io.EOF {
			if !hasRoot {
				return nil, errors.New("missing XML root")
			}
			return root.fields, nil
		}
		if err != nil {
			return nil, err
		}
		current := stack[len(stack)-1]
		switch t := tok.(type) {
		case xml.Directive:
			for _, m := range xmlDefaults.FindAllStringSubmatch(string(t), -1) {
				if defaults[m[1]] == nil {
					defaults[m[1]] = object{}
				}
				for _, a := range xmlAttribute.FindAllStringSubmatch(m[2], -1) {
					defaults[m[1]][prefix+a[1]] = a[2] + a[3]
				}
			}
		case xml.Comment:
			current.fields["#comment"] = strings.TrimSpace(string(t))
		case xml.StartElement:
			if len(stack) > 512 {
				return nil, errors.New("XML nesting exceeds 512 levels")
			}
			if len(stack) == 1 && hasRoot {
				return nil, errors.New("multiple XML roots")
			}
			hasRoot = true
			child := &element{name: t.Name.Local, fields: map[string]any{}}
			for k, v := range defaults[t.Name.Local] {
				child.fields[k] = v
			}
			for _, attr := range t.Attr {
				child.fields[prefix+attr.Name.Local] = attr.Value
			}
			stack = append(stack, child)
		case xml.CharData:
			current.text.Write(t)
		case xml.EndElement:
			stack = stack[:len(stack)-1]
			parent := stack[len(stack)-1].fields
			var value any
			if text := strings.TrimSpace(current.text.String()); text != "" {
				if len(current.fields) == 0 {
					value = text
				} else {
					current.fields["#text"] = text
				}
			}
			if len(current.fields) > 0 {
				value = current.fields
			}
			if old, ok := parent[current.name]; ok {
				items, ok := old.([]any)
				if !ok {
					items = []any{old}
				}
				value = append(items, value)
			}
			parent[current.name] = value
		}
	}
}

func config(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		obj := map[string]any{}
		section := obj
		rows := []any{}
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			invalid := fmt.Errorf("invalid %s line %d", name, i+1)
			f := strings.Fields(line)
			switch name {
			case "fstab":
				if len(f) < 3 {
					return nil, invalid
				}
				r := map[string]any{"fs_spec": unescapeMount(f[0]), "fs_file": unescapeMount(f[1]), "fs_vfstype": unescapeMount(f[2]), "fs_mntops": nil, "fs_freq": number("0", o.Raw), "fs_passno": number("0", o.Raw)}
				for i, key := range []string{"fs_mntops", "fs_freq", "fs_passno"} {
					if len(f) <= 3+i || strings.HasPrefix(f[i+3], "#") {
						break
					}
					if i == 0 {
						r[key] = unescapeMount(f[i+3])
					} else {
						r[key] = number(f[i+3], o.Raw)
					}
				}
				rows = append(rows, r)
			case "resolve-conf":
				if pos := strings.IndexAny(line, "#;"); pos >= 0 {
					f = strings.Fields(line[:pos])
				}
				if len(f) < 2 {
					return nil, invalid
				}
				switch f[0] {
				case "nameserver":
					list, _ := obj["nameservers"].([]string)
					obj["nameservers"] = append(list, f[1])
				case "domain":
					obj["domain"] = f[1]
				default:
					list, _ := obj[f[0]].([]string)
					obj[f[0]] = append(list, f[1:]...)
				}
			case "hashsum":
				if strings.HasPrefix(line, "\\") {
					line = strings.NewReplacer("\\\\", "\\", "\\n", "\n", "\\r", "\r").Replace(line[1:])
				}
				if i, j := strings.Index(line, " ("), strings.LastIndex(line, ") = "); i > 0 && j >= i+2 {
					var mode any
					if !o.Raw {
						mode = "binary"
					}
					rows = append(rows, map[string]any{"filename": line[i+2 : j], "hash": line[j+4:], "mode": mode})
					continue
				}
				hash, tail, ok := strings.Cut(line, " ")
				if !ok || len(tail) < 2 {
					return nil, invalid
				}
				mode := tail[:1]
				if !o.Raw {
					switch mode {
					case "*":
						mode = "binary"
					case " ":
						mode = "text"
					case "^":
						mode = "bits"
					case "U":
						mode = "universal"
					}
				}
				rows = append(rows, map[string]any{"hash": hash, "filename": tail[1:], "mode": mode})
			default:
				if strings.HasPrefix(name, "ini") && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
					key := line[1 : len(line)-1]
					section, _ = obj[key].(map[string]any)
					if section == nil {
						section = map[string]any{}
						obj[key] = section
					}
					continue
				}
				sep := "="
				if name == "lsb-release" {
					sep = ":"
				}
				if strings.HasPrefix(name, "ini") {
					if i := strings.IndexAny(line, "=:"); i >= 0 {
						sep = line[i : i+1]
					} else if o.Raw && name == "ini" {
						section[line] = nil
						continue
					} else {
						line += "="
					}
				}
				key, value, ok := strings.Cut(line, sep)
				if !ok {
					return nil, invalid
				}
				key = strings.TrimSpace(key)
				value = strings.TrimSpace(value)
				if strings.HasPrefix(name, "ini") && !o.Raw && len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[0] == value[len(value)-1] {
					value = value[1 : len(value)-1]
				}
				if strings.HasSuffix(name, "-dup") {
					values, _ := section[key].([]string)
					section[key] = append(values, value)
				} else {
					section[key] = value
				}
			}
		}
		if name == "fstab" || name == "hashsum" {
			return rows, nil
		}
		return obj, nil
	}
}

var versionPattern = regexp.MustCompile("^([0-9]+)[.]([0-9]+)[.]([0-9]+)(?:-([0-9a-zA-Z.-]+))?(?:[+]([0-9a-zA-Z.-]+))?$")

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func parseVersion(_ context.Context, b []byte, o Options) (any, error) {
	m := versionPattern.FindStringSubmatch(strings.TrimSpace(string(b)))
	if m == nil {
		return nil, errors.New("invalid semantic version")
	}
	return map[string]any{"major": number(m[1], o.Raw), "minor": number(m[2], o.Raw), "patch": number(m[3], o.Raw), "prerelease": nullable(m[4]), "build": nullable(m[5])}, nil
}
func parseEmail(_ context.Context, b []byte, _ Options) (any, error) {
	a, err := mail.ParseAddress(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	local, domain, _ := strings.Cut(a.Address, "@")
	user, plus, _ := strings.Cut(local, "+")
	return map[string]any{"local": local, "username": user, "local_plus_suffix": nullable(plus), "display_name": nullable(a.Name), "domain": domain}, nil
}
func windowsPath(s string) bool {
	return len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') || strings.HasPrefix(s, "\\\\") || strings.HasPrefix(s, "%") && strings.Contains(s, "\\")
}
func pathData(s string) any {
	if windowsPath(s) {
		s = strings.ReplaceAll(s, "/", "\\")
		if len(s) > 3 {
			s = strings.TrimRight(s, "\\")
		}
		parts := strings.Split(strings.TrimRight(s, "\\"), "\\")
		if strings.HasPrefix(s, "\\\\") && len(parts) >= 4 {
			parts = append([]string{strings.Join(parts[:4], "\\") + "\\"}, parts[4:]...)
		} else if strings.HasSuffix(parts[0], ":") {
			parts[0] += "\\"
		}
		name := parts[len(parts)-1]
		parent := strings.Join(parts[:len(parts)-1], "\\")
		if len(parts) > 2 {
			parent = strings.TrimSuffix(parts[0], "\\") + "\\" + strings.Join(parts[1:len(parts)-1], "\\")
		}
		ext := path.Ext(name)
		if ext == name {
			ext = ""
		}
		return object{"path": s, "parent": parent, "filename": name, "stem": strings.TrimSuffix(name, ext), "extension": strings.TrimPrefix(ext, "."), "path_list": parts}
	}
	name := path.Base(s)
	ext := path.Ext(name)
	if ext == name {
		ext = ""
	}
	parts := strings.Split(s, "/")
	if strings.HasPrefix(s, "/") {
		parts[0] = "/"
	}
	return map[string]any{"path": s, "parent": path.Dir(s), "filename": name, "stem": strings.TrimSuffix(name, ext), "extension": strings.TrimPrefix(ext, "."), "path_list": parts}
}
func parsePath(_ context.Context, b []byte, _ Options) (any, error) {
	return pathData(strings.TrimSpace(string(b))), nil
}
func parsePaths(_ context.Context, b []byte, _ Options) (any, error) {
	paths := []any{}
	sep := ":"
	if windowsPath(strings.TrimSpace(string(b))) {
		sep = ";"
	}
	for _, s := range strings.Split(strings.TrimSpace(string(b)), sep) {
		paths = append(paths, pathData(s))
	}
	return paths, nil
}
