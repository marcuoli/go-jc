package jc

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

func readBlocks(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		for _, block := range strings.Split(text, "\n\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if strings.TrimSpace(block) == "" {
				continue
			}
			row := map[string]any{}
			if name == "pkg-index-deb" {
				block = strings.NewReplacer("\n ", "  ", "\n\t", "  ").Replace(block)
			}
			if name == "jar-manifest" {
				if strings.HasSuffix(strings.TrimSpace(block), "archives were successfully processed.") {
					continue
				}
				if strings.HasPrefix(block, "Archive:") {
					lines := strings.Split(block, "\n")
					if len(lines) > 1 && strings.HasPrefix(strings.TrimSpace(lines[1]), "inflating:") {
						block = strings.Join(append(lines[:1], lines[2:]...), "\n")
					}
				}
				block = strings.ReplaceAll(block, "\n ", "")
			}
			for _, line := range strings.Split(strings.TrimSpace(block), "\n") {
				if strings.HasPrefix(line, "HTTP/") {
					f := strings.SplitN(line, " ", 3)
					if len(f) < 2 {
						return nil, errors.New("missing HTTP status")
					}
					row["_type"] = "response"
					row["_response_version"] = f[0]
					row["_response_status"] = number(f[1], false)
					if len(f) == 3 {
						row["_response_reason"] = f[2]
					}
					continue
				}
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					return nil, errors.New("expected header name and value")
				}
				v = strings.TrimSpace(v)
				if name == "pkg-index-deb" {
					key := fieldKey(k)
					if key == "description" {
						v, _, _ = strings.Cut(v, "  ")
					}
					if key == "description_en" {
						key = "description"
					}
					if o.Raw && key != "description" {
						v = strings.ReplaceAll(v, ",  ", ", ")
					}
					row[key] = v
					if !o.Raw {
						switch key {
						case "size", "installed_size":
							row[key] = number(v, false)
						case "depends", "conflicts", "suggests", "recommends", "replaces", "breaks", "pre_depends", "tag", "enhances":
							items := strings.Split(v, ",")
							for j := range items {
								items[j] = strings.TrimSpace(items[j])
							}
							row[key] = items
						}
					}
					continue
				}
				if name == "pkg-index-apk" {
					if o.Raw {
						row[k] = v
						continue
					}
					key := map[string]string{"P": "package", "V": "version", "A": "architecture", "T": "description", "S": "package_size", "I": "installed_size", "D": "dependencies", "L": "license", "U": "url", "o": "origin", "m": "maintainer", "C": "checksum", "t": "build_time", "c": "commit", "p": "provides", "i": "install_if", "k": "provider_priority"}[k]
					if key == "" {
						key = k
					}
					switch k {
					case "S", "I", "t", "k":
						row[key] = number(v, false)
					case "m":
						if !strings.HasSuffix(v, ">") {
							row[key] = map[string]any{"name": v}
							continue
						}
						idx := strings.LastIndex(v, "<")
						if idx < 0 {
							row[key] = map[string]any{"name": v}
							continue
						}
						name, email := v[:idx], v[idx+1:]
						row[key] = map[string]any{"name": strings.TrimSpace(name), "email": strings.TrimSuffix(email, ">")}
					case "D", "p", "i":
						row[key] = strings.Fields(v)
					default:
						row[key] = v
					}
					continue
				}
				if name == "jar-manifest" {
					row[strings.ReplaceAll(k, "-", "_")] = v
					continue
				}
				k = strings.ToLower(strings.TrimSpace(k))
				row[k] = v
				if k == "content-length" {
					row[k] = number(v, o.Raw)
				}
			}
			rows = append(rows, row)
		}
		return rows, nil
	}
}

func colonFields(line string) []string {
	var fields []string
	var value strings.Builder
	escaped := false
	for _, ch := range line {
		switch {
		case escaped:
			value.WriteRune(ch)
			escaped = false
		case ch == '\\':
			escaped = true
		case ch == ':':
			fields = append(fields, value.String())
			value.Reset()
		default:
			value.WriteRune(ch)
		}
	}
	if escaped {
		value.WriteByte('\\')
	}
	return append(fields, value.String())
}

func records(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		obj := map[string]any{}
		brewType := ""
		if name == "brew-search" && strings.Contains(strings.TrimSpace(string(b)), "\n\n") {
			brewType = "formula"
		}
		matchedHost := ""
		lastLine := ""
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if name == "history" && lastLine != "" && strings.TrimSpace(line) != "" {
				f := strings.Fields(line)
				if _, ok := number(f[0], false).(int64); !ok {
					if o.Raw {
						obj[lastLine] = asText(obj[lastLine]) + "\n" + line
					} else {
						r := rows[len(rows)-1].(map[string]any)
						r["command"] = asText(r["command"]) + "\n" + line
					}
					continue
				}
			}
			original := strings.TrimLeft(strings.TrimSuffix(line, "\r"), " \t")
			line = strings.TrimSpace(line)
			if name == "known-hosts" && strings.HasPrefix(line, "# Host ") {
				matchedHost, _, _ = strings.Cut(line[7:], " found:")
				continue
			}
			if name == "brew-search" && line == "" && brewType == "formula" {
				brewType = "cask"
			}
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			bad := fmt.Errorf("invalid %s row %d", name, i+1)
			f := strings.Fields(line)
			row := map[string]any{}
			switch name {
			case "update-alt-gs":
				if len(f) < 3 {
					return nil, bad
				}
				row["name"] = f[0]
				row["status"] = f[1]
				row["current"] = strings.Join(f[2:], " ")
			case "postconf":
				if len(f) < 8 {
					return nil, bad
				}
				for i, key := range []string{"service_name", "service_type", "private", "unprivileged", "chroot", "wake_up_time", "process_limit"} {
					row[key] = f[i]
					if o.Raw || i < 2 {
						continue
					}
					switch f[i] {
					case "-":
						row[key] = nil
					case "y", "n":
						row[key] = f[i] == "y"
					default:
						row[key] = number(strings.TrimSuffix(f[i], "?"), false)
					}
				}
				row["command"] = strings.Join(f[7:], " ")
				if !o.Raw {
					row["no_wake_up_before_first_use"] = nil
					if f[5] != "-" {
						row["no_wake_up_before_first_use"] = strings.HasSuffix(f[5], "?")
					}
				}
			case "dpkg-l":
				if strings.HasPrefix(line, "├") || strings.HasPrefix(line, "─") || strings.HasPrefix(line, "│") || strings.HasPrefix(line, "┼") || strings.HasPrefix(line, "Desired=") || strings.HasPrefix(line, "|") || strings.HasPrefix(line, "+++") {
					continue
				}
				if len(f) < 5 || len(f[0]) < 2 {
					return nil, bad
				}
				row["codes"] = f[0]
				row["name"] = f[1]
				row["version"] = f[2]
				row["architecture"] = f[3]
				row["description"] = strings.Join(f[4:], " ")
				if !o.Raw {
					if strings.HasSuffix(f[0], "R") {
						row["error"] = "reinstall required"
					}
					row["desired"] = map[byte]string{'i': "install", 'r': "remove", 'p': "purge", 'h': "hold", 'u': "unknown"}[f[0][0]]
					row["status"] = map[byte]string{'i': "installed", 'n': "not installed", 'c': "config-files", 'U': "unpacked", 'W': "trigger await", 't': "trigger pending", 'F': "half-configured", 'H': "half-installed", 'h': "half installed"}[f[0][1]]
				}
			case "hash":
				if f[0] == "hits" {
					continue
				}
				if len(f) < 2 {
					return nil, bad
				}
				row["hits"] = number(f[0], o.Raw)
				tail := original[len(f[0]):]
				if !strings.HasPrefix(tail, "\t") {
					tail = strings.TrimLeft(tail, " ")
				} else {
					tail = tail[1:]
				}
				row["command"] = tail
			case "git-diff":
				parts := strings.Split(line, "\t")
				if len(parts) < 2 || len(parts[0]) == 0 {
					return nil, bad
				}
				for j, p := range parts {
					if decoded, err := strconv.Unquote(p); err == nil {
						parts[j] = decoded
					}
				}
				status := parts[0]
				row["status"] = status
				row["path"] = parts[len(parts)-1]
				row["old_path"] = nil
				row["similarity"] = nil
				if len(parts) == 3 {
					row["old_path"] = parts[1]
				}
				if len(status) > 1 {
					row["similarity"] = number(status[1:], o.Raw)
				}
				if !o.Raw {
					row["status"] = status[:1]
					row["status_description"] = nullable(map[string]string{"A": "Added", "D": "Deleted", "M": "Modified", "R": "Renamed", "C": "Copied", "U": "Unmerged", "T": "Type changed"}[status[:1]])
				}
			case "brew-search":
				if strings.HasPrefix(line, "==>") {
					if strings.Contains(line, "Casks") {
						brewType = "cask"
					} else {
						brewType = "formula"
					}
					continue
				}
				for _, pkg := range f {
					if pkg != "✔" {
						rows = append(rows, object{"name": pkg, "type": nullable(brewType)})
					}
				}
				continue
			case "jobs":
				if len(f) < 3 {
					return nil, bad
				}
				row["job_number"] = number(strings.Trim(f[0], "[]+-"), o.Raw)

				if strings.HasSuffix(f[0], "+") {
					row["history"] = "current"
				} else if strings.HasSuffix(f[0], "-") {
					row["history"] = "previous"
				}
				row["status"] = f[1]
				row["command"] = strings.Join(f[2:], " ")
			case "find":
				if o.Raw {
					rows = append(rows, line)
					continue
				}
				j := strings.LastIndexByte(line, '/')
				if j > 0 {
					row["path"] = line[:j]
				} else {
					row["path"] = nil
				}
				row["node"] = nullable(line[j+1:])
				if strings.HasPrefix(line, "find: ") {
					row["node"] = nil
					row["path"] = nil
					row["error"] = line
				}
			case "os-prober":
				parts := strings.SplitN(line, ":", 4)
				if len(parts) != 4 {
					return nil, bad
				}
				for j, key := range []string{"partition", "name", "short_name", "type"} {
					row[key] = parts[j]
				}
				return row, nil
			case "ip-route":
				hop := f[0] == "nexthop"
				switch f[0] {
				case "local", "unicast", "broadcast", "multicast", "throw", "unreachable", "prohibit", "blackhole", "nat", "anycast":
					row["type"] = f[0]
					f = f[1:]
				}
				if len(f) == 0 {
					continue
				}
				if !hop {
					row["ip"] = f[0]
				}
				for j := 1; j < len(f); j++ {
					key := f[j]
					switch key {
					case "linkdown", "dead":
						row["status"] = key
					case "via", "dev", "table", "proto", "scope", "src", "pref", "metric", "weight":
						j++
						if j < len(f) && key == "via" && (f[j] == "inet6" || f[j] == "inet") {
							j++
						}
						if j >= len(f) {
							return nil, bad
						}
						row[key] = f[j]
						if key == "metric" || key == "weight" {
							row[key] = number(f[j], o.Raw)
						}
					}
				}
				if hop && len(rows) > 0 {
					parent := rows[len(rows)-1].(map[string]any)
					parent["nexthops"] = append(entries(parent["nexthops"]), row)
					continue
				}
			case "pip-list":
				if f[0] == "Package" || strings.HasPrefix(f[0], "---") {
					continue
				}
				if len(f) < 2 {
					return nil, bad
				}
				row["package"] = f[0]
				row["version"] = strings.Trim(f[1], "()")
			case "git-ls-remote":
				if len(f) != 2 {
					return nil, bad
				}
				if !o.Raw {
					obj[f[1]] = f[0]
					continue
				}
				row["commit"] = f[0]
				row["reference"] = f[1]
			case "history":
				lastLine = f[0]
				cmd := strings.TrimLeft(original[len(f[0]):], " \t")
				if o.Raw {
					obj[f[0]] = cmd
					continue
				}
				row["line"] = number(f[0], false)
				row["command"] = cmd
			case "pgpass":
				fields := colonFields(line)
				if len(fields) != 5 {
					return nil, bad
				}
				for j, k := range []string{"hostname", "port", "database", "username", "password"} {
					row[k] = fields[j]
				}
			case "gshadow":
				fields := strings.Split(line, ":")
				if len(fields) != 4 {
					return nil, bad
				}
				row["group_name"] = fields[0]
				row["password"] = fields[1]
				for j, key := range []string{"administrators", "members"} {
					members := strings.Split(fields[j+2], ",")
					if !o.Raw && fields[j+2] == "" {
						members = []string{}
					}
					row[key] = members
				}
			case "shadow":
				fields := strings.Split(line, ":")
				if len(fields) != 9 {
					return nil, bad
				}
				row["username"] = fields[0]
				row["password"] = fields[1]
				for j, key := range []string{"last_changed", "minimum", "maximum", "warn", "inactive", "expire"} {
					value := fields[j+2]
					row[key] = number(value, o.Raw)
					if !o.Raw && value == "" {
						row[key] = nil
					}
				}
			case "known-hosts", "authorized-keys":
				rest := original
				field := func() string {
					quoted := false
					for i := 0; i < len(rest); i++ {
						if rest[i] == '\\' && i+1 < len(rest) && rest[i+1] == '"' {
							i++
							continue
						}
						if rest[i] == '"' {
							quoted = !quoted
						}
						if !quoted && (rest[i] == ' ' || rest[i] == '\t') {
							v := rest[:i]
							rest = strings.TrimLeft(rest[i:], " \t")
							return v
						}
					}
					v := rest
					rest = ""
					return v
				}
				first := field()
				if name == "known-hosts" {
					row["marker"] = nil
					row["matched_host"] = nullable(matchedHost)
					if strings.HasPrefix(first, "@") {
						row["marker"] = first
						first = field()
					}
					row["hosts"] = first
					if !o.Raw {
						row["hosts"] = strings.Split(first, ",")
						row["hashed"] = strings.HasPrefix(first, "|")
					}
					first = field()
				} else {
					row["options"] = nil
					options := []string{}
					if !strings.HasPrefix(first, "ssh-") && !strings.HasPrefix(first, "rsa-") && !strings.HasPrefix(first, "ecdsa-") && !strings.HasPrefix(first, "sk-") && !strings.HasPrefix(first, "webauthn-") && (!strings.Contains(first, "@") || strings.ContainsAny(first, ",=")) {
						row["options"] = first
						start := 0
						quoted := false
						for i := 0; i < len(first); i++ {
							if first[i] == '\\' && i+1 < len(first) && first[i+1] == '"' {
								i++
								continue
							}
							if first[i] == '"' {
								quoted = !quoted
							}
							if !quoted && first[i] == ',' {
								options = append(options, first[start:i])
								start = i + 1
							}
						}
						options = append(options, first[start:])
						first = field()
					}
					if !o.Raw {
						row["options"] = options
					}
				}
				if rest == "" {
					continue
				}
				row["type"] = first
				row["key"] = field()
				row["comment"] = nullable(rest)
			}
			rows = append(rows, row)
		}
		if name == "git-ls-remote" && !o.Raw || name == "history" && o.Raw {
			return obj, nil
		}
		return rows, nil
	}
}
