package jc

import (
	"context"
	"strconv"
	"strings"
	"time"
)

func packageDetails(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rpm := name == "rpm-qi"
		pac := name == "pacman"
		rows := []any{}
		row := object{}
		var key string
		var value strings.Builder
		flush := func() {
			if key == "" {
				return
			}
			v := strings.Trim(value.String(), " \t\r")

			k := key
			if rpm && key == "description" {
				v = strings.TrimPrefix(value.String(), " ")
			}
			value.Reset()
			key = ""
			if k == "description_en" {
				k = "description"
			}
			row[k] = v
			if pac && o.Raw {
				if v == "None" {
					row[k] = nil
					if k == "optional_deps" || k == "required_by" || k == "backup_files" {
						delete(row, k)
					}
				} else if k == "required_by" || k == "backup_files" {
					row[k] = strings.Split(v, "\n")
				} else if k == "optional_deps" {
					row[k] = accountSeparator.Split(v, -1)
				}
			}
			if o.Raw {
				return
			}
			if pac {
				if k == "backup_files" && v == "None" {
					delete(row, k)
					return
				}
				if v == "None" {
					row[k] = nil
				}
				switch k {
				case "backup_files", "optional_deps", "required_by", "depends_on", "provides", "conflicts_with", "replaces", "optional_for", "licenses", "groups", "validated_by":
					list := []any{}
					if v != "None" {
						for _, entry := range accountSeparator.Split(v, -1) {
							if k == "optional_deps" {
								pkg, desc, _ := strings.Cut(entry, ": ")
								list = append(list, object{"name": pkg, "description": desc})
							} else {
								list = append(list, entry)
							}
						}
					} else if k == "optional_deps" || k == "required_by" {
						delete(row, k)
						return
					} else if k == "validated_by" {
						return
					}
					row[k] = list
				case "download_size", "installed_size":
					num, unit, _ := strings.Cut(v, " ")
					if n, err := strconv.ParseFloat(num, 64); err == nil && n != 0 {
						row[k+"_bytes"] = int64(n * map[string]float64{"B": 1, "KiB": 1024, "MiB": 1048576, "GiB": 1073741824}[unit])
					}
				case "install_date", "build_date":
					if i := strings.LastIndex(v, " "); i > 0 {
						if ts, err := time.ParseInLocation("Mon 02 Jan 2006 03:04:05 PM", v[:i], o.Location); err == nil {
							row[k+"_epoch"] = ts.Unix()
						}
					}
				}
				return
			}
			switch k {
			case "epoch", "installed_size", "size":
				row[k] = number(v, false)
			case "depends", "pre_depends", "recommends", "suggests", "conflicts", "breaks", "provides", "enhances", "replaces", "tag":
				list := strings.Split(v, ",")
				for i, s := range list {
					list[i] = strings.TrimSpace(s)
				}
				row[k] = list
			case "build_date", "install_date":
				prefix := strings.TrimSuffix(k, "_date")
				if k == "install_date" {
					prefix = k
				}
				row[prefix+"_epoch_utc"] = nil
				row[prefix+"_epoch"] = nil
				if ts, err := time.ParseInLocation("Mon 02 Jan 2006 03:04:05 PM MST", v, o.Location); err == nil {
					row[prefix+"_epoch"] = ts.Unix()
				}
			}
		}
		finish := func() {
			flush()
			if len(row) > 0 {
				rows = append(rows, row)
				row = object{}
			}
		}
		for _, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSuffix(line, "\r")
			if !rpm && line == "" || rpm && strings.HasPrefix(line, "Name ") && strings.HasPrefix(strings.TrimLeft(line[4:], " "), ":") {
				finish()
			}
			if line == "" {
				continue
			}
			if rpm && key == "description" || !rpm && strings.ContainsRune(" \t\v\f", rune(line[0])) {
				if pac {
					if o.Raw && (key == "backup_files" || key == "required_by") {
						value.WriteByte('\n')
						value.WriteString(strings.TrimSpace(line))
						continue
					}
					if key != "description" {
						value.WriteByte(' ')
					}
					value.WriteByte(' ')
					value.WriteString(strings.TrimSpace(line))
					continue
				}
				if !rpm && key == "description" {
					continue
				}
				if rpm {
					value.WriteByte(' ')
					value.WriteString(line)
					continue
				}
				value.WriteByte(' ')
				if key == "description_en" {
					value.WriteByte(' ')
				}
				value.WriteString(strings.TrimSpace(line))
				continue
			}
			flush()
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			key = fieldKey(k)
			value.WriteString(strings.Trim(v, " \t"))
		}
		finish()
		return rows, nil
	}
}
