package jc

import (
	"context"
	"strings"
	"time"
)

func packageDetails(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rpm := name == "rpm-qi"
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
			if o.Raw {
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
