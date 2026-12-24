package jc

import (
	"context"
	"strings"
)

func linkedLibraries(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var file, version object
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.Trim(line, " \t\r")
		if s == "" || s == "Version information:" {
			continue
		}
		if strings.HasSuffix(s, ":") && s == line {
			file = object{"file": strings.TrimSuffix(s, ":"), "dependencies": []any{}, "version_info": []any{}}
			version = nil
			rows = append(rows, file)
			continue
		}
		if file == nil && !strings.Contains(s, "=>") && !strings.Contains(s, " (0x") {
			continue
		}
		if file == nil {
			file = object{"file": nil, "dependencies": []any{}, "version_info": []any{}}
			rows = append(rows, file)
		}
		if strings.HasSuffix(s, ":") {
			version = object{"for": strings.TrimSuffix(s, ":"), "requires": []any{}}
			file["version_info"] = append(entries(file["version_info"]), version)
			continue
		}
		if version != nil {
			left, path, ok := strings.Cut(s, " => ")
			if !ok || path == "not found" {
				continue
			}
			if i := strings.LastIndex(left, " ("); i >= 0 && strings.HasSuffix(left, ")") {
				version["requires"] = append(entries(version["requires"]), object{"name": left[:i], "version": left[i+2 : len(left)-1], "path": path})
			}
			continue
		}
		var address any
		if i := strings.LastIndex(s, " (0x"); i >= 0 && strings.HasSuffix(s, ")") {
			address = s[i+2 : len(s)-1]
			s = s[:i]
		}
		name, path, ok := strings.Cut(s, " => ")
		if !ok && address == nil {
			continue
		}
		if !o.Raw && path == "not found" {
			path = ""
		}
		file["dependencies"] = append(entries(file["dependencies"]), object{"name": name, "path": nullable(path), "address": address})
	}
	return rows, nil
}
