package jc

import (
	"context"
	"errors"
	"strings"
)

func findMounts(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var starts []int
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(s) == "" {
			continue
		}
		if starts == nil {
			for _, k := range []string{"TARGET", "SOURCE", "FSTYPE", "OPTIONS"} {
				i := strings.Index(s, k)
				if i < 0 || len(starts) > 0 && i <= starts[len(starts)-1] {
					return nil, errors.New("expected TARGET SOURCE FSTYPE OPTIONS")
				}
				starts = append(starts, i)
			}
			continue
		}
		var f []string
		if starts[1] == 7 {
			f = strings.SplitN(s, " ", 4)
		} else {
			runes := []rune(s)
			for j, i := range starts {
				end := len(runes)
				if j < 3 {
					end = min(end, starts[j+1])
				}
				f = append(f, strings.TrimSpace(string(runes[min(end, i):end])))
			}
		}
		if len(f) < 4 || f[2] == "" {
			if fields := strings.Fields(s); len(fields) == 4 {
				f = fields
			}
		}
		if len(f) < 4 {
			continue
		}
		r := object{"target": strings.TrimLeft(f[0], "│├─└ |`-"), "source": nullable(f[1]), "fstype": f[2], "options": f[3]}
		if !o.Raw {
			opts := []string{}
			kv, repeated := object{}, object{}
			for _, p := range mountOptions(f[3]) {
				k, v, ok := strings.Cut(p, "=")
				if !ok {
					opts = append(opts, p)
					continue
				}
				v = strings.TrimSuffix(strings.TrimPrefix(v, "\""), "\"")
				if old, found := kv[k]; found {
					if repeated[k] == nil {
						repeated[k] = []any{old}
					}
					repeated[k] = append(entries(repeated[k]), v)
				}
				kv[k] = v
			}
			r["options"] = opts
			if len(kv) > 0 {
				r["kv_options"] = kv
			}
			if len(repeated) > 0 {
				r["kv_options_repeated"] = repeated
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}
