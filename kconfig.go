package jc

import (
	"context"
	"strconv"
	"strings"
)

func kconfig(ctx context.Context, b []byte, o Options) (any, error) {
	root := object{}
	section := root
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if line[0] == '[' && strings.HasSuffix(line, "]") {
			section = root
			for _, k := range strings.Split(line[1:len(line)-1], "][") {
				if strings.HasPrefix(k, "$") {
					continue
				}
				if obj(section[k]) == nil {
					section[k] = object{}
				}
				section = obj(section[k])
			}
			continue
		}
		k, v, found := strings.Cut(line, "=")
		if o.Raw {
			section[k] = v
			if !found {
				section[k] = nil
			}
			continue
		}
		var value strings.Builder
		for len(v) > 0 {
			if strings.HasPrefix(v, "\\s") {
				value.WriteByte(' ')
				v = v[2:]
				continue
			}
			if v[0] == '\\' {
				if c, multi, tail, err := strconv.UnquoteChar(v, 0); err == nil {
					if multi {
						value.WriteRune(c)
					} else {
						value.WriteByte(byte(c))
					}
					v = tail
					continue
				}
			}
			value.WriteByte(v[0])
			v = v[1:]
		}
		section[k] = value.String()
	}
	return root, nil
}
