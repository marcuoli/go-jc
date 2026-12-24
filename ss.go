package jc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

var ssLine = regexp.MustCompile("^(\\w+)\\s+([A-Z_-]+)\\s+(\\d+)\\s+(\\d+)\\s+(.+)$")
var ssUnix = regexp.MustCompile("^(.+) (\\d+)\\s+(.+) (\\d+)(?:\\s+(.*))?$")
var ssProcess = regexp.MustCompile("\\(\"(.*?)\",pid=([0-9]+),fd=([0-9]+)\\)")
var ssOption = regexp.MustCompile("(?:^|\\s+)(users|ino|uid|sk|cgroup|v6only|timer):")

func ssOptions(s string) object {
	s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "<->"))
	opts := object{}
	matches := ssOption.FindAllStringSubmatchIndex(s, -1)
	for i, m := range matches {
		end := len(s)
		if i+1 < len(matches) {
			end = matches[i+1][0]
		}
		v := strings.TrimSpace(s[m[1]:end])
		k := s[m[2]:m[3]]
		switch k {
		case "cgroup":
			// The cgroup path can itself contain option-looking text.
			path := s[m[1]:]
			if i := strings.LastIndex(path, " v6only:"); i >= 0 && (path[i+8:] == "0" || path[i+8:] == "1") {
				opts["v6only"] = path[i+8:]
				path = path[:i]
			}
			opts[k] = path
			return opts
		case "ino":
			k = "inode_number"
		case "uid":
			k = "uid_number"
		case "sk":
			k = "cookie"
		case "users":
			users := object{}
			for _, user := range ssProcess.FindAllStringSubmatch(v, -1) {
				users[user[2]] = object{"user": user[1], "file_descriptor": user[3]}
			}
			if len(users) > 0 {
				opts["process_id"] = users
				continue
			}
		case "timer":
			t := strings.Split(strings.Trim(v, "()"), ",")
			if len(t) == 3 {
				opts[k] = object{"timer_name": t[0], "expire_time": t[1], "retrans": t[2]}
				continue
			}
		}
		opts[k] = v
	}
	return opts
}

func parseSS(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "`- ") && len(rows) > 0 && rows[len(rows)-1].(object)["netid"] == "sctp" {
			s = "sctp" + s[2:]
		}
		m := ssLine.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		r := object{"netid": m[1], "state": m[2], "recv_q": number(m[3], o.Raw), "send_q": number(m[4], o.Raw)}
		tail := m[5]
		f := strings.Fields(tail)
		if len(f) < 2 {
			continue
		}
		var opts string
		switch {
		case strings.HasPrefix(m[1], "u_"):
			u := ssUnix.FindStringSubmatch(tail)
			if u == nil {
				continue
			}
			r["path"], r["local_port"], r["peer_address"], r["peer_port"] = u[1], u[2], strings.TrimSpace(u[3]), u[4]
			opts = u[5]
		case m[1] == "nl":
			peer := f[len(f)-1]
			channel := strings.TrimSpace(strings.TrimSuffix(tail, peer))
			if j := strings.LastIndex(channel, "/"); j >= 0 {
				r["pid"] = number(channel[j+1:], o.Raw)
				channel = channel[:j]
			}
			r["channel"] = channel
			endpoint(r, "peer", peer, false, o.Raw)
		case strings.HasPrefix(m[1], "p_"):
			r["link_layer"], r["interface"], _ = strings.Cut(f[0], ":")
			r["peer_address"] = f[1]
			opts = strings.Join(f[2:], " ")
		default:
			endpoint(r, "local", f[0], false, o.Raw)
			endpoint(r, "peer", f[1], false, o.Raw)
			if host, iface, ok := strings.Cut(asText(r["local_address"]), "%"); ok {
				r["local_address"], r["interface"] = host, iface
			}
			opts = strings.Join(f[2:], " ")
		}
		if info := ssOptions(opts); len(info) > 0 {
			r["opts"] = info
		}
		if !o.Raw {
			for _, k := range []string{"local_port", "peer_port"} {
				if n, e := strconv.Atoi(asText(r[k])); e == nil && n >= 0 {
					r[k+"_num"] = n
				}
			}
		}
		rows = append(rows, r)
	}
	return rows, nil
}
