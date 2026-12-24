package jc

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"
)

var digEDNS = regexp.MustCompile("version: ([0-9]+), flags:([^;]*); (?:MBZ: [^,]+, )?udp: ([0-9]+)")

func parseDig(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	r := object{}
	section := ""
	transfer := false
	flush := func() {
		if len(r) > 0 {
			rows = append(rows, r)
			r = object{}
		}
		section = ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.Contains(s, "<<>> DiG") {
			flush()
			transfer = strings.Contains(strings.ToUpper(s), "AXFR ")
			continue
		}
		if strings.HasPrefix(s, ";; ->>HEADER<<-") {
			flush()
			for _, p := range strings.Split(strings.TrimPrefix(s, ";; ->>HEADER<<- "), ", ") {
				k, v, ok := strings.Cut(p, ": ")
				if !ok {
					continue
				}
				r[k] = v
				if k == "id" {
					r[k] = number(v, o.Raw)
				}
			}
			continue
		}
		if strings.HasPrefix(s, ";; flags:") {
			flags, counts, _ := strings.Cut(strings.TrimPrefix(s, ";; flags:"), ";")
			r["flags"] = strings.Fields(flags)
			for _, p := range strings.Split(counts, ",") {
				k, v, ok := strings.Cut(strings.TrimSpace(p), ": ")
				if ok {
					r[strings.ToLower(k)+"_num"] = number(v, o.Raw)
				}
			}
			continue
		}
		if strings.HasSuffix(s, " SECTION:") {
			section = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(s, ";; "), " SECTION:"))
			continue
		}
		if s == ";; OPT PSEUDOSECTION:" {
			section = "opt"
			r["opt_pseudosection"] = object{}
			continue
		}
		if strings.HasPrefix(s, ";;") {
			k, v, _ := strings.Cut(strings.TrimPrefix(s, ";; "), ": ")
			switch k {
			case "Query time":
				r["query_time"] = v
				if !o.Raw {
					r["query_time"] = number(strings.TrimSuffix(v, " msec"), false)
				}
			case "SERVER":
				r["server"] = v
			case "WHEN":
				r["when"] = v
				if !o.Raw {
					if ts, e := time.Parse(time.UnixDate, v); e == nil {
						r["when_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, o.Location).Unix()
						r["when_epoch_utc"] = nil
						if zone, _ := ts.Zone(); zone == "UTC" || zone == "GMT" {
							r["when_epoch_utc"] = ts.Unix()
						}
					}
				}
			case "QUERY SIZE":
				r["query_size"] = number(v, o.Raw)
			case "MSG SIZE  rcvd", "MSG SIZE rcvd":
				r["rcvd"] = number(v, o.Raw)
			case "XFR size":
				r["size"] = v
				flush()
			}
			continue
		}
		if section == "opt" {
			opt, ok := r["opt_pseudosection"].(object)
			if !ok {
				return nil, errors.New("missing OPT pseudosection header")
			}
			if m := digEDNS.FindStringSubmatch(s); m != nil {
				opt["edns"] = object{"version": number(m[1], o.Raw), "flags": strings.Fields(m[2]), "udp": number(m[3], o.Raw)}
			}
			if v, ok := strings.CutPrefix(s, "; COOKIE: "); ok {
				opt["cookie"] = v
			}
			if _, v, ok := strings.Cut(s, "(\""); ok && strings.HasPrefix(s, "; NSID:") {
				opt["nsid"] = strings.TrimSuffix(v, "\")")
			}
			continue
		}
		f := strings.Fields(s)
		if section == "question" && len(f) >= 3 {
			r["question"] = object{"name": strings.TrimPrefix(f[0], ";"), "class": f[1], "type": f[2]}
			continue
		}
		if len(f) < 5 || strings.HasPrefix(s, ";") {
			continue
		}
		if section == "" {
			section = "answer"
			if transfer {
				section = "axfr"
			}
		}
		data := strings.Join(f[4:], " ")
		if section != "axfr" {
			data = strings.Trim(data, "\"")
		}
		records, _ := r[section].([]any)
		r[section] = append(records, object{"name": f[0], "ttl": number(f[1], o.Raw), "class": f[2], "type": f[3], "data": data})
	}
	flush()
	return rows, nil
}
