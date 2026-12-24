package jc

import (
	"context"
	"strings"
)

func parseTracepath(ctx context.Context, b []byte, o Options) (any, error) {
	result := object{"pmtu": nil, "forward_hops": nil, "return_hops": nil}
	hops := []any{}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := strings.Fields(line)
		if len(f) < 2 || !strings.HasSuffix(f[0], ":") {
			continue
		}
		if f[0] == "Resume:" {
			for j := 1; j+1 < len(f); j += 2 {
				if key := map[string]string{"pmtu": "pmtu", "hops": "forward_hops", "back": "return_hops"}[f[j]]; key != "" {
					result[key] = number(f[j+1], o.Raw)
				}
			}
			continue
		}
		h := object{"ttl": number(strings.TrimRight(f[0], "?:"), o.Raw), "guess": strings.HasSuffix(f[0], "?:"), "reached": false, "host": f[1], "reply_ms": nil, "pmtu": nil, "asymmetric_difference": nil}
		if f[1] == "no" && len(f) > 2 && f[2] == "reply" {
			h["host"] = nil
		}
		for j := 2; j < len(f); j++ {
			switch f[j] {
			case "reached":
				h["reached"] = true
			case "pmtu", "asymm":
				if j+1 < len(f) {
					k := "pmtu"
					if f[j] == "asymm" {
						k = "asymmetric_difference"
					}
					j++
					h[k] = number(f[j], o.Raw)
					if k == "pmtu" {
						result[k] = h[k]
					}
				}
			default:
				if v, ok := strings.CutSuffix(f[j], "ms"); ok {
					h["reply_ms"] = rate(v, o.Raw)
				}
			}
		}
		hops = append(hops, h)
	}
	result["hops"] = hops
	return result, nil
}
