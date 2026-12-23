package jc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

var mountEscape = regexp.MustCompile("\\\\[0-7]{3}")

func unescapeMount(s string) string {
	return mountEscape.ReplaceAllStringFunc(s, func(v string) string { n, _ := strconv.ParseInt(v[1:], 8, 32); return string([]byte{byte(n)}) })
}

var attrNames = map[rune]string{
	's': "secure_deletion", 'u': "undelete", 'S': "synchronous_updates", 'i': "immutable", 'a': "append_only", 'A': "no_atime", 'c': "compression_requested", 'C': "no_cow", 'd': "no_dump", 'D': "synchronous_directory_updates", 'e': "extents", 'E': "encrypted", 'F': "casefold", 'I': "indexed_directory", 'j': "journaled_data", 'N': "inline_data", 'P': "project_hierarchy", 't': "no_tailmerging", 'T': "top_of_directory_hierarchies", 'x': "dax", 'm': "dont_compress", 'V': "verity",
}

func storageRows(name string) func(context.Context, []byte, Options) (any, error) {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		var keys []string
		var ends []int
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			r := object{}
			switch name {
			case "lsattr":
				if strings.Contains(f[0], ":") || strings.Contains(f[0], "/") {
					continue
				}
				r["file"] = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), f[0]))
				if o.Raw {
					r["attributes"] = f[0]
				} else {
					for _, a := range f[0] {
						if k := attrNames[a]; k != "" {
							r[k] = true
						}
					}
				}
			case "swapon":
				if f[0] == "NAME" || f[0] == "Filename" {
					keys = strings.Fields("name type size used priority uuid label")
					continue
				}
				if len(keys) == 0 || len(f) < 5 {
					continue
				}
				for i, v := range f {
					if i >= len(keys) {
						break
					}
					r[keys[i]] = v
					// jc normalizes swap sizes and priority even in raw mode.
					switch i {
					case 2, 3:
						r[keys[i]] = dfBytes(v)
					case 4:
						r[keys[i]] = number(v, false)
					}
				}
			case "lsof":
				// Column ends preserve empty cells and spaces in account names.
				// COMMAND and TASKCMD are left aligned, NAME consumes the remainder.
				if f[0] == "COMMAND" {
					keys = nil
					ends = nil
					pos := 0
					for _, v := range f {
						pos += strings.Index(line[pos:], v) + len(v)
						keys = append(keys, strings.ToLower(strings.ReplaceAll(v, "/", "_")))
						ends = append(ends, pos)
					}
					continue
				}
				if len(keys) == 0 {
					continue
				}
				start := 0
				for i, k := range keys {
					end := min(len(line), ends[i])
					if k == "command" || k == "taskcmd" || k == "fd" || k == "size_off" || k == "device" || k == "type" || k == "user" {
						for end < len(line) && end > 0 && line[end-1] != ' ' && line[end] != ' ' {
							end++
						}
					}
					if k == "node" && end < len(line) && line[end] != ' ' {
						for end > start && line[end-1] != ' ' {
							end--
						}
					}
					end = max(start, end)
					if i == len(keys)-1 {
						end = len(line)
					}
					v := strings.TrimSpace(line[start:end])
					start = end
					r[k] = nullable(v)
					if !o.Raw {
						switch k {
						case "pid", "tid", "ppid", "pgid", "node", "size_off":
							r[k] = raidNumber(strings.TrimPrefix(v, "0t"), false)
						}
					}
				}
			}
			rows = append(rows, r)
		}
		return rows, nil
	}
}
