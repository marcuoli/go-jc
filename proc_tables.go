package jc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

var errProcUnknown = errors.New("unknown proc layout")
var procKinds = func() map[string]bool {
	kinds := map[string]bool{}
	for _, p := range ExtendedCatalog() {
		if k, ok := strings.CutPrefix(p.Argument, "--proc-"); ok {
			kinds[k] = true
		}
	}
	return kinds
}()

var procSignatures = []struct{ prefix, kind string }{
	{"BOOT_IMAGE=", "cmdline"}, {"processor", "cpuinfo"}, {"Character devices:", "devices"}, {"MemTotal:", "meminfo"}, {"Page block order:", "pagetypeinfo"}, {"major minor", "partitions"}, {"slabinfo - version:", "slabinfo"}, {"cpu ", "stat"}, {"Filename", "swaps"}, {"Linux version ", "version"}, {"nr_free_pages ", "vmstat"}, {"rtc_time", "driver-rtc"}, {"IP address", "net-arp"}, {"Idx", "net-igmp"}, {"protocol ", "net-protocols"}, {"Iface", "net-route"}, {"Num ", "net-unix"}, {"pos:", "pid-fdinfo"}, {"rchar:", "pid-io"}, {"Name:", "pid-status"}, {"TcpExt:", "net-netstat"}, {"IpExt:", "net-netstat"},
}

func detectProc(s string) string {
	s = strings.TrimSpace(s)
	for _, p := range procSignatures {
		if strings.HasPrefix(s, p.prefix) {
			return p.kind
		}
	}
	first, rest, _ := strings.Cut(s, "\n")
	f := strings.Fields(first)
	if len(f) == 0 {
		return ""
	}
	switch {
	case len(f) >= 6 && strings.HasPrefix(f[5], "0x") && (f[4] == "Live" || f[4] == "Loading" || f[4] == "Unloading"):
		return "modules"
	case f[0] == "Node":
		if len(f) == 4 {
			return "zoneinfo"
		}
		return "buddyinfo"
	case f[0] == "name" && strings.HasPrefix(rest, "driver"):
		return "crypto"
	case strings.HasPrefix(first, "CPU0"):
		if strings.HasPrefix(strings.TrimSpace(rest), "HI:") {
			return "softirqs"
		}
		return "interrupts"
	case strings.HasPrefix(first, "00000000-"):
		return "iomem"
	case strings.HasPrefix(first, "0000-"):
		return "ioports"
	case strings.HasPrefix(first, "reg") && strings.Contains(first, "base="):
		return "mtrr"
	case strings.HasPrefix(first, "0x") && strings.Contains(f[0], "-0x"):
		return "vmallocinfo"
	case strings.HasPrefix(first, "Inter-|"):
		if strings.Contains(first, "Receive") {
			return "net-dev"
		}
		return "net-wireless"
	case f[0] == "sk":
		if strings.Contains(first, "RefCnt") {
			return "net-packet"
		}
		return "net-netlink"
	case f[0] == "sl" && strings.Contains(first, "local_address"):
		if strings.HasSuffix(strings.TrimSpace(first), "drops") {
			return "net-udp"
		}
		return "net-tcp"
	case mountHeader.MatchString(first):
		return "pid-mountinfo"
	case strings.Contains(f[0], "-") && len(f[0]) >= 17:
		if strings.HasPrefix(rest, "Size:") {
			return "pid-smaps"
		}
		return "pid-maps"
	case len(f) > 1 && strings.HasPrefix(f[1], "("):
		return "pid-stat"
	case len(f) > 2 && strings.HasSuffix(f[0], ":"):
		return "locks"
	case len(f) >= 4 && strings.Contains(first, " (") && strings.Contains(first, ")"):
		return "consoles"
	case len(f) == 2 && strings.Contains(f[0], "."):
		return "uptime"
	case len(f) == 5 && strings.Contains(f[3], "/"):
		return "loadavg"
	case len(f) == 10 && len(f[0]) == 32:
		return "net-ipv6-route"
	case len(f) == 6 && len(f[0]) == 32:
		return "net-if-inet6"
	case len(f) == 6 && len(f[2]) == 32:
		return "net-igmp6"
	case len(f) == 5 && len(f[4]) == 12:
		return "net-dev-mcast"
	case len(f[0]) >= 8 && len(f) <= 100 && len(f) > 1 && strings.Trim(f[0], "abcdef0123456789") == "" && raidNumber(f[1], false) == nil:
		return "pid-numa-maps"
	case len(f) == 7 && rest == "":
		return "pid-statm"
	case len(f) >= 14 && raidNumber(f[0], false) != nil:
		return "diskstats"
	case f[0] == "nodev" || len(f) == 1 && strings.Contains(rest, "\t"):
		return "filesystems"
	}
	return ""
}

// A leading underscore marks a textual column, including zero-padded
// hexadecimal fields that should never be coerced to decimal numbers.
func procFields(keys string, values []string, raw bool) object {
	out := object{}
	for i, k := range strings.Fields(keys) {
		if i >= len(values) {
			break
		}
		out[strings.TrimPrefix(k, "_")] = number(values[i], raw || strings.HasPrefix(k, "_"))
	}
	return out
}
func procNumbers(fields []string, raw bool) []any {
	v := make([]any, len(fields))
	for i, s := range fields {
		v[i] = number(s, raw)
	}
	return v
}

var procLayouts = map[string]string{
	"diskstats":      "maj min _device reads_completed reads_merged sectors_read read_time_ms writes_completed writes_merged sectors_written write_time_ms io_in_progress io_time_ms weighted_io_time_ms discards_completed_successfully discards_merged sectors_discarded discarding_time_ms flush_requests_completed_successfully flushing_time_ms",
	"swaps":          "_filename _type size used priority",
	"partitions":     "major minor num_blocks _name",
	"net-arp":        "_IP_address _HW_type _Flags _HW_address _Mask _Device",
	"net-dev":        "_interface r_bytes r_packets r_errs r_drop r_fifo r_frame r_compressed r_multicast t_bytes t_packets t_errs t_drop t_fifo t_colls t_carrier t_compressed",
	"net-dev-mcast":  "index _interface dmi_u dmi_g _dmi_address",
	"net-if-inet6":   "_address _index _prefix _scope _flags _name",
	"net-igmp6":      "index _name _address users _group reporters",
	"net-ipv6-route": "_dest_net _dest_prefix _source_net _source_prefix _next_hop _metric _ref_count _use_count _flags _device",
	"net-netlink":    "_sk Eth Pid _Groups Rmem Wmem Dump Locks Drops Inode",
	"net-packet":     "_sk RefCnt Type _Proto Iface R Rmem User Inode",
	"net-route":      "_Iface _Destination _Gateway _Flags RefCnt Use Metric _Mask MTU Window IRTT",
}
var procMTRR = regexp.MustCompile(`^(\w+): base=(\w+) \(\s*(\d+)MB\), size=\s*(\w+), count=(\d+): (.*)$`)

func readProcData(ctx context.Context, kind, s string, raw bool) (any, error) {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if s == "" {
		switch kind {
		case "cmdline", "devices", "driver-rtc", "loadavg", "meminfo", "pagetypeinfo", "pid-fdinfo", "pid-io", "pid-stat", "pid-statm", "pid-status", "stat", "uptime", "version", "vmstat":
			return object{}, nil
		}
		return []any{}, nil
	}
	switch kind {
	case "pid-maps", "pid-fdinfo", "pid-smaps", "pid-mountinfo", "version", "net-netstat":
		if data, k := procSpecial(s, raw); k != "" {
			if k != strings.TrimPrefix(kind, "pid-") {
				return nil, fmt.Errorf("expected %s layout, found %s", kind, k)
			}
			return data, nil
		}
	case "pid-statm":
		return procFields("size resident shared text lib data dt", strings.Fields(s), false), nil
	case "uptime", "loadavg":
		f := strings.Fields(strings.ReplaceAll(s, "/", " "))
		keys := "up_time idle_time"
		if kind == "loadavg" {
			keys = "load_1m load_5m load_15m running available last_pid"
		}
		if len(f) != len(strings.Fields(keys)) {
			return nil, fmt.Errorf("invalid %s record", kind)
		}
		r := procFields(keys, f, raw)
		for i, k := range strings.Fields(keys) {
			if i < 2 || i == 2 && kind == "loadavg" {
				r[k] = rate(f[i], raw && kind == "loadavg")
			}
		}
		return r, nil
	case "cmdline":
		return kernelArgs(s), nil
	}
	lines := strings.Split(s, "\n")
	rows := []any{}
	out := object{}
	var group object
	header := strings.Fields(lines[0])
	skip := map[string]int{"partitions": 1, "swaps": 1, "net-arp": 1, "net-dev": 2, "net-netlink": 1, "net-packet": 1, "net-route": 1, "net-protocols": 1, "net-unix": 1, "net-tcp": 1, "net-udp": 1, "net-wireless": 2, "interrupts": 1, "softirqs": 1, "slabinfo": 2, "net-igmp": 1}[kind]
	for i, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if i < skip {
			continue
		}
		line = strings.TrimSpace(line)
		f := strings.Fields(line)
		if len(f) == 0 {
			group = nil
			continue
		}
		if layout := procLayouts[kind]; layout != "" {
			if kind == "net-dev" {
				dev, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				if raw {
					dev += ":"
				}
				f = append([]string{dev}, strings.Fields(v)...)
			}
			rows = append(rows, procFields(layout, f, raw))
			continue
		}
		switch kind {
		case "buddyinfo":
			if len(f) > 4 {
				rows = append(rows, object{"node": number(strings.TrimSuffix(f[1], ","), raw), "zone": f[3], "free_chunks": procNumbers(f[4:], raw)})
			}
		case "devices":
			if strings.HasSuffix(line, "devices:") {
				group = object{}
				out[strings.ToLower(f[0])] = group
			} else if group != nil && len(f) > 1 {
				group[f[0]] = append(entries(group[f[0]]), f[1])
			}
		case "filesystems":
			rows = append(rows, object{"nodev": f[0] == "nodev", "filesystem": f[len(f)-1]})
		case "iomem", "ioports":
			a, dev, _ := strings.Cut(line, " : ")
			start, end, _ := strings.Cut(a, "-")
			rows = append(rows, object{"start": start, "end": end, "device": dev})
		case "meminfo", "pid-io", "vmstat":
			if len(f) > 1 {
				out[strings.TrimSuffix(f[0], ":")] = number(f[1], false)
			}
		case "modules":
			if len(f) >= 6 {
				r := procFields("_module size used _used_by _status _location", f, raw)
				if len(f) > 6 {
					r["taint_state"] = f[6]
					if !raw {
						var flags, labels []string
						for _, c := range strings.Trim(f[6], "()") {
							flags = append(flags, string(c))
							labels = append(labels, map[rune]string{'P': "Proprietary or non-GPL-compatible module loaded", 'E': "Unsigned module loaded", 'O': "Out-of-tree (externally built) module loaded"}[c])
						}
						r["taint_state"], r["taint_state_verbose"] = flags, labels
					}
				}
				r["used_by"] = strings.FieldsFunc(strings.TrimSuffix(f[3], "-"), func(c rune) bool { return c == ',' })
				if f[3] == "-" {
					r["used_by"] = []string{}
				}
				rows = append(rows, r)
			}
		case "mtrr":
			if a, b, ok := strings.Cut(line, ", count="); ok && !strings.Contains(b, ":") {
				if j := strings.LastIndex(a, ": "); j > strings.Index(a, "size=") {
					line = a[:j] + ", count=" + b + a[j:]
				}
			}
			if m := procMTRR.FindStringSubmatch(line); m != nil {
				if !raw {
					m[4] = strings.TrimRight(m[4], "KkMB")
				}
				rows = append(rows, procFields("_register _base base_mb size count _type", m[1:], raw))
			}
		case "locks":
			blocked := len(f) > 1 && f[1] == "->"
			if blocked {
				f = append(f[:1], f[2:]...)
			}
			if len(f) >= 8 {
				f[0] = strings.TrimSuffix(f[0], ":")
				r := procFields("id _class _type _access pid _maj _min inode _start _end", strings.Fields(strings.ReplaceAll(strings.Join(f, " "), ":", " ")), raw)
				if strings.HasPrefix(f[5], "<none>") {
					r["maj"], r["min"], r["inode"], r["start"], r["end"] = nil, nil, nil, f[6], f[7]
				}
				r["blocked"] = blocked
				rows = append(rows, r)
			}
		case "softirqs":
			r := procFields(strings.Join(header, " "), f[1:], false)
			r["counter"] = strings.TrimSuffix(f[0], ":")
			rows = append(rows, r)
		case "interrupts":
			n := min(len(header), len(f)-1)
			r := object{"irq": strings.TrimSuffix(f[0], ":"), "cpu_num": len(header), "interrupts": procNumbers(f[1:n+1], raw)}
			if raidNumber(strings.TrimSuffix(f[0], ":"), false) == nil {
				r["type"] = strings.Join(f[n+1:], " ")
				if len(f) == n+1 && len(rows) > 0 {
					r["type"] = obj(rows[len(rows)-1])["type"]
				}
				r["device"] = nil
			} else if len(f) > n+1 {
				r["type"] = f[n+1]
				r["device"] = f[n+2:]
			}
			rows = append(rows, r)
		case "slabinfo":
			if len(f) >= 16 {
				r := procFields("_name active_objs num_objs obj_size obj_per_slab pages_per_slab", f, false)
				r["tunables"] = procFields("limit batch_count shared_factor", f[8:11], false)
				r["slabdata"] = procFields("active_slabs num_slabs shared_avail", f[13:], false)
				rows = append(rows, r)
			}
		case "net-igmp":
			if len(f) >= 5 && f[2] == ":" {
				group = procFields("index _device", f, raw)
				group["count"] = number(f[3], raw)
				group["querier"] = f[4]
				group["groups"] = []any{}
				rows = append(rows, group)
			} else if group != nil {
				group["groups"] = append(entries(group["groups"]), procFields("_address users _timer reporter", f, raw))
			}
		case "net-unix":
			r := procFields("_Num _RefCount _Protocol _Flags _Type _St Inode _Path", f, raw)
			if len(f) > 7 {
				r["Path"] = strings.Join(f[7:], " ")
			}
			rows = append(rows, r)
		case "net-protocols":
			r := object{}
			for j, k := range header {
				if j >= len(f) {
					break
				}
				r[k] = number(f[j], raw)
				if !raw && (j == 6 || j >= 8) {
					r[k] = f[j] == "y" || f[j] == "yes"
				}
			}
			rows = append(rows, r)
		default:
			return procDetails(kind, s, raw)
		}
	}
	switch kind {
	case "meminfo", "pid-io", "vmstat", "devices":
		return out, nil
	}
	return rows, nil
}

// Kernel command lines group on double quotes. Backslashes and single
// quotes are ordinary characters, unlike shell syntax.
func kernelArgs(s string) object {
	r := object{}
	init := false
	for len(s) > 0 {
		quoted := false
		i := 0
		for ; i < len(s); i++ {
			if s[i] == '"' {
				quoted = !quoted
			}
			if !quoted && strings.IndexByte(" \t\n\r\v\f", s[i]) >= 0 {
				break
			}
		}
		tok := strings.ReplaceAll(s[:i], "\"", "")
		s = strings.TrimLeft(s[i:], " \t\n\r\v\f")
		if tok == "--" {
			if init {
				break
			}
			init = true
			r["_init_args"] = []any{}
			continue
		}
		if init {
			r["_init_args"] = append(entries(r["_init_args"]), tok)
			continue
		}
		k, v, ok := strings.Cut(tok, "=")
		if !ok || k == "_options" || k == "_init_args" || k == "_repeated" {
			r["_options"] = append(entries(r["_options"]), tok)
			continue
		}
		if old, ok := r[k]; ok {
			if r["_repeated"] == nil {
				r["_repeated"] = object{}
			}
			a := obj(r["_repeated"])
			if a[k] == nil {
				a[k] = []any{old}
			}
			a[k] = append(entries(a[k]), v)
		}
		r[k] = v
	}
	return r
}
