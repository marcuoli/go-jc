package jc

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"
)

var routeCodes = map[rune]string{'U': "UP", 'G': "GATEWAY", 'S': "STATIC", 'H': "HOST", 'R': "REJECT", 'c': "PRCLONING", 'C': "CLONING", 'L': "LLINFO", 'W': "WASCLONED", 'I': "IFSCOPE", 'i': "IFREF", 'r': "ROUTER", 'm': "MULTICAST", 'b': "BROADCAST"}

func endpoint(row object, side, value string, bsd, raw bool) {
	sep := ":"
	if bsd {
		sep = "."
	}
	i := strings.LastIndex(value, sep)
	if j := strings.LastIndex(value, ".z39."); bsd && j >= 0 {
		i = j
	}
	if i < 0 {
		row[side+"_address"] = value
		return
	}
	port := value[i+1:]
	row[side+"_address"] = value[:i]
	row[side+"_port"] = port
	if !raw {
		if n, err := strconv.Atoi(port); err == nil && n > 0 {
			row[side+"_port_num"] = n
		}
	}
}

func netstatProgram(row object, v string, raw bool) {
	if pid, name, ok := strings.Cut(v, "/"); ok {
		row["pid"] = number(pid, raw)
		row["program_name"] = name
	} else {
		row["program_name"] = nil
	}
}

func unixSocket(s string, program, security, raw bool) object {
	prefix, tail, ok := strings.Cut(s, "[")
	f := strings.Fields(prefix)
	if !ok || len(f) < 2 {
		return nil
	}
	flags, tail, ok := strings.Cut(tail, "]")
	parts := strings.Fields(tail)
	if !ok || len(parts) < 2 {
		return nil
	}
	row := object{"kind": "socket", "proto": f[0], "refcnt": number(f[1], raw), "flags": nullable(strings.TrimSpace(flags)), "type": parts[0], "state": nil}
	parts = parts[1:]
	if _, err := strconv.ParseUint(parts[0], 10, 64); err != nil {
		row["state"] = parts[0]
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return nil
	}
	row["inode"] = number(parts[0], raw)
	parts = parts[1:]
	tail = strings.TrimLeft(tail, " \t")
	count := 2
	if row["state"] != nil {
		count++
	}
	for range count {
		_, tail, _ = strings.Cut(tail, " ")
		tail = strings.TrimLeft(tail, " \t")
	}
	if program {
		// Linux reserves 20 columns for the PID and command, which may contain spaces.
		width := min(20, len(tail))
		name := strings.TrimSpace(tail[:width])
		tail = strings.TrimLeft(tail[width:], " \t")
		netstatProgram(row, name, raw)
	}
	if security {
		row["security_context"], tail, _ = strings.Cut(tail, " ")
		tail = strings.TrimLeft(tail, " ")
	}
	if tail != "" {
		row["path"] = tail
	}
	return row
}

var netHeaders = strings.NewReplacer("Local Address", "local_address", "Foreign Address", "foreign_address", "PID/Program name", "program_name", "Security Context", "security_context", "Log ID", "log", "(state)", "State")

func parseNetstat(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var keys []string
	var kind, section string
	var win, bsd bool
	raw := o.Raw
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		f := strings.Fields(s)
		// A BSD UNIX socket path may include newlines and text resembling headers.
		// Only an address row or the next complete section terminates the path.
		if kind == "socket" && len(keys) > 0 && len(rows) > 0 && s != "Registered kernel control modules" {
			if _, err := strconv.ParseUint(f[0], 16, 64); err != nil || len(f) < 8 {
				last := rows[len(rows)-1].(object)
				if path, ok := last["addr"].(string); ok {
					last["addr"] = path + "\n" + s
					continue
				}
			}
		}
		if strings.HasPrefix(s, "Active UNIX") && !strings.HasPrefix(s, "Active UNIX domain sockets") {
			continue
		}
		if strings.HasPrefix(s, "Active ") || strings.HasPrefix(s, "Registered kernel") || s == "Internet:" || s == "Internet6:" {
			section = s
			keys = nil
			continue
		}
		if len(f) > 1 && (f[0] == "id" && f[1] == "flags" || f[0] == "kctlref" || f[0] == "pcb" || f[0] == "Destination" && f[1] == "Gateway" || f[0] == "Iface" && f[1] == "MTU" || f[0] == "Name" && f[1] == "Mtu" || f[0] == "Address" && f[1] == "Type" || f[0] == "Proto" && (f[1] == "Recv-Q" || f[1] == "Rexmit" || f[1] == "Local" || f[1] == "RefCnt") || f[0] == "Tcpcb" || f[0] == "Socket" || f[0] == "Id" || f[0] == "ID") {
			kind = "network"
			switch f[0] {
			case "Destination":
				kind = "route"
			case "Iface", "Name":
				kind = "interface"
			case "Address":
				kind = "socket"
			}
			if strings.Contains(s, "RefCnt") {
				kind = "unix"
			}
			win = strings.HasPrefix(strings.Join(f, " "), "Proto Local Address")
			bsd = strings.Contains(s, "(state)") || strings.Contains(s, "Rexmit") || strings.Contains(s, "R-MBUF")
			keys = strings.Fields(netHeaders.Replace(strings.Join(f, " ")))
			for i, k := range keys {
				switch k {
				case "Netif", "Name":
					if kind == "route" || kind == "interface" {
						k = "iface"
					}
				case "Flags":
					if kind == "route" {
						k = "route_flags"
					}
				case "Refs", "Ref":
					if kind == "route" {
						k = "route_refs"
					}
				case "Inode":
					if kind == "socket" {
						k = "unix_inode"
					}
				case "flags", "flags1":
					k = "unix_" + k
				case "state":
					if slices.Contains(keys, "State") || strings.Contains(s, "(state)") {
						k = "so_state"
					}
				}
				keys[i] = strings.ReplaceAll(strings.ToLower(k), "-", "_")
			}
			continue
		}
		if len(keys) == 0 {
			continue
		}
		if win && (f[0] != "TCP" && f[0] != "UDP" || len(f) < 2) {
			if len(rows) > 0 && (strings.HasPrefix(s, "[") || strings.HasPrefix(s, "Can not")) {
				rows[len(rows)-1].(object)["program_name"] = s
			}
			continue
		}
		if kind == "unix" {
			if r := unixSocket(s, slices.Contains(keys, "program_name"), slices.Contains(keys, "security_context"), raw); r != nil {
				rows = append(rows, r)
			}
			continue
		}
		if len(f) < 3 && !win || kind == "interface" && len(f) < len(keys)-1 || f[0] == "Proto" && kind == "network" {
			continue
		}
		row := object{}
		if !win {
			row["kind"] = kind
		}
		if kind == "network" && (strings.HasPrefix(section, "Active ") || strings.HasPrefix(section, "Registered ")) && !strings.HasPrefix(section, "Active Internet") && !win {
			row["kind"] = strings.TrimSuffix(section, "s")
		}
		rest := f
		for i, k := range keys {
			if (k == "local_address" || k == "foreign_address") && row["proto"] == "unspec" {
				row[k] = nil
				continue
			}
			if k == "address" && kind == "interface" && len(f) < len(keys) {
				row[k] = nil
				continue
			}
			if (k == "rexmit" || k == "ooorcv" || k == "0_win") && len(rest) == 2 {
				row[k] = nil
				if raw {
					row[k] = ""
				}
				continue
			}
			if win && len(rest) == 0 {
				break
			}
			if k == "state" && kind == "network" && (bsd || strings.Contains(line, ":") || win) {
				absent := len(rest) == 0 || rest[0] == "-" || strings.Contains(rest[0], "/") || rest[0][0] >= '0' && rest[0][0] <= '9'
				if (absent || strings.HasPrefix(asText(row["proto"]), "udp") && slices.Contains(keys, "user")) && !strings.HasPrefix(asText(row["proto"]), "raw") && row["kind"] == "network" || win && absent {
					if win {
						row[k] = ""
					} else if !slices.Contains(keys, "tcpcb") {
						row[k] = nil
					}
					continue
				}
			}
			if len(rest) == 0 {
				break
			}
			v := rest[0]
			rest = rest[1:]
			switch k {
			case "pcbcount", "rcvbuf", "sndbuf", "vendor", "class", "subcla", "unit":
				row[k] = number(v, raw)
			case "local_address", "foreign_address":
				endpoint(row, strings.TrimSuffix(k, "_address"), v, bsd, raw)
			case "program_name":
				end := len(rest) - (len(keys) - i - 1)
				if slices.Contains(keys, "timer") {
					end--
				}
				if end > 0 {
					v += " " + strings.Join(rest[:end], " ")
					rest = rest[end:]
				}
				netstatProgram(row, v, raw)
			case "timer", "addr":
				row[k] = strings.Join(append([]string{v}, rest...), " ")
				rest = nil
			case "process:pid":
				for len(rest) > 0 && !strings.Contains(v, ":") {
					v += " " + rest[0]
					rest = rest[1:]
				}
				row[k] = v
			case "route_flags":
				row[k] = v
				pretty := []string{}
				for _, c := range v {
					if val := routeCodes[c]; val != "" {
						pretty = append(pretty, val)
					}
				}
				row["route_flags_pretty"] = pretty
			case "rexmt", "persist", "keep", "2msl", "delack", "rcvtime":
				row[k] = rate(v, raw)
			case "proto":
				row[k] = v
				if !win {
					switch strings.TrimRight(v, "46") {
					case "tcp", "udp", "sctp", "divert", "icm", "raw":
						p := strings.TrimRight(v, "46")
						if p == "icm" {
							p = "icmp"
						}
						if p == "raw" {
							row["transport_protocol"] = nil
						} else {
							row["transport_protocol"] = p
						}
						row["network_protocol"] = "ipv4"
						if strings.HasSuffix(v, "6") {
							row["network_protocol"] = "ipv6"
						}
					}
				}
			case "recv_q", "send_q", "pid", "inode", "rxbytes", "txbytes", "mss", "window", "irtt", "metric", "route_refs", "use", "mtu", "rx_ok", "tx_ok", "rx_err", "tx_err", "rx_drp", "tx_drp", "rx_ovr", "tx_ovr", "rexmit", "ooorcv", "0_win", "r_mbuf", "s_mbuf", "r_clus", "s_clus", "r_hiwa", "s_hiwa", "r_lowa", "s_lowa", "r_bcnt", "s_bcnt", "r_bmax", "s_bmax", "ipkts", "ierrs", "idrop", "opkts", "oerrs", "coll", "ibytes", "obytes":
				if v == "-" && !raw {
					row[k] = nil
				} else {
					row[k] = number(v, raw)
				}
			default:
				row[k] = v
			}
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 && len(keys) == 0 {
		return nil, errors.New("missing netstat header")
	}
	return rows, nil
}
