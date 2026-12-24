package jc

import (
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

const pidColumns = "pid _comm _state ppid pgrp session tty_nr tpg_id flags minflt cminflt majflt cmajflt utime stime cutime cstime priority nice num_threads itrealvalue starttime vsize rss rsslim startcode endcode startstack kstkeep kstkeip signal blocked sigignore sigcatch wchan nswap cnswap exit_signal processor rt_priority policy delayacct_blkio_ticks guest_time cguest_time start_data end_data start_brk arg_start arg_end env_start env_end exit_code"

func procDetails(kind, s string, raw bool) (any, error) {
	switch kind {
	case "zoneinfo":
		return zoneRecords(s), nil
	case "pid-stat":
		// comm can contain parentheses and newlines. Only the final ')' terminates it.
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j <= i {
			return nil, errProcUnknown
		}
		r := procFields(pidColumns, append([]string{strings.TrimSpace(s[:i]), s[i+1 : j]}, strings.Fields(s[j+1:])...), raw)
		if !raw {
			if v, ok := r["rsslim"].(string); ok {
				if n, e := strconv.ParseUint(v, 10, 64); e == nil {
					r["rsslim"] = n
				}
			}
			if v, ok := r["wchan"].(string); ok {
				if n, e := strconv.ParseUint(v, 10, 64); e == nil {
					r["wchan"] = n
				}
			}
			r["state_pretty"] = map[any]string{"S": "Sleeping in an interruptible wait", "R": "Running", "D": "Waiting in uninterruptible disk sleep", "Z": "Zombie", "T": "Stopped", "I": "Idle", "X": "Dead"}[r["state"]]
		}
		return r, nil
	case "cpuinfo", "crypto", "driver-rtc", "pid-status", "pid-fdinfo":
		rows := []any{}
		for _, block := range strings.Split(s, "\n\n") {
			r := object{}
			for _, line := range strings.Split(block, "\n") {
				k, v, ok := strings.Cut(line, ":")
				if !ok {
					continue
				}
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				if kind == "pid-fdinfo" {
					fdField(r, line, k, v, raw)
					continue
				}
				r[k] = v
				if raw {
					continue
				}
				f := strings.Fields(v)
				if kind == "pid-status" {
					switch k {
					case "State":
						if len(f) > 0 {
							r[k] = f[0]
							r["State_pretty"] = strings.Trim(strings.TrimPrefix(v, f[0]), " ()")
						}
					case "NStgid", "NSpid", "NSpgid", "NSsid":
						if len(f) > 0 {
							r[k] = number(f[0], false)
							r[k+"_list"] = procNumbers(f, false)
						}
					case "Uid", "Gid":
						r[k] = procNumbers(f, false)
					case "Cpus_allowed", "Mems_allowed":
						r[k] = strings.Split(v, ",")
					case "SigQ":
						if a, b, ok := strings.Cut(v, "/"); ok {
							r["SigQ_current"] = number(a, false)
							r["SigQ_limit"] = number(b, false)
						}
					case "Tgid", "Ngid", "Pid", "PPid", "TracerPid", "FDSize", "CoreDumping", "THP_enabled", "Threads", "NoNewPrivs", "Seccomp", "voluntary_ctxt_switches", "nonvoluntary_ctxt_switches":
						r[k] = number(v, false)
					default:
						if strings.HasSuffix(v, " kB") {
							r[k] = number(strings.TrimSuffix(v, " kB"), false)
						}
					}
					continue
				}
				r[k] = number(v, false)
				if kind != "crypto" && (v == "yes" || v == "no") {
					r[k] = v == "yes"
				}
				if kind == "cpuinfo" {
					switch k {
					case "cpu MHz", "bogomips":
						r[k] = rate(v, false)
					case "flags", "bugs":
						r[k] = f
					case "cache size":
						if len(f) >= 2 {
							r["cache_size_num"] = number(f[0], false)
							r["cache_size_unit"] = f[1]
						}
					case "address sizes":
						if len(f) > 3 {
							r["address_size_physical"] = number(f[0], false)
							r["address_size_virtual"] = number(f[3], false)
						}
					case "power management":
						if v == "" {
							r[k] = nil
						}
					}
				}
			}
			if kind != "cpuinfo" && kind != "crypto" {
				return r, nil
			}
			if len(r) > 0 {
				rows = append(rows, r)
			}
		}
		return rows, nil
	}
	return procRecords(kind, s, raw)
}

func fdField(r object, line, k, v string, raw bool) {
	f := strings.Fields(line)
	if len(f) > 1 && (f[0] == "inotify" || f[0] == "fanotify") {
		m := object{}
		for _, part := range f[1:] {
			a, b, _ := strings.Cut(part, ":")
			m[a] = b
			if !raw && a == "wd" {
				m[a], _ = strconv.ParseUint(b, 16, 64)
			}
		}
		if f[0] == "inotify" {
			r["inotify"] = append(entries(r["inotify"]), m)
		} else if m["flags"] != nil {
			r["fanotify"] = m
		} else {
			if r["fanotify"] == nil {
				r["fanotify"] = object{}
			}
			a := obj(r["fanotify"])
			a["marks"] = append(entries(a["marks"]), m)
		}
		return
	}
	switch k {
	case "flags":
		r[k] = v
		if !raw {
			r[k], _ = strconv.ParseUint(v, 8, 64)
		}
	case "lock":
		r[k] = append(entries(r[k]), v)
	case "it_value", "it_interval":
		r[k] = procNumbers(strings.Fields(strings.ReplaceAll(strings.Trim(v, "()"), ",", " ")), false)
	case "pos", "ino", "mnt_id", "size", "count", "ticks", "clockid", "settime flags":
		r[k] = number(v, raw)
	default:
		r[k] = v
	}
}

func procSocket(kind string, f []string, raw bool) object {
	keys := "_entry _local_address _local_port _remote_address _remote_port _state _tx_queue _rx_queue timer_active _jiffies_until_timer_expires _unrecovered_rto_timeouts uid unanswered_0_window_probes inode sock_ref_count _sock_mem_loc "
	if kind == "net-udp" {
		keys += "drops"
	} else {
		keys += "retransmit_timeout soft_clock_tick ack_quick_pingpong sending_congestion_window slow_start_size_threshold"
	}
	r := procFields(keys, f, raw)
	if !raw {
		for _, side := range []string{"local", "remote"} {
			v, _ := r[side+"_address"].(string)
			b, e := hex.DecodeString(v)
			if e != nil || len(b) != 4 && len(b) != 16 {
				continue
			}
			if len(b) == 16 {
				ip, _ := netip.AddrFromSlice(b)
				r["opposite_endian_"+side+"_address"] = ip.String()
			}
			// Linux prints each 32-bit address word in host byte order.
			for i := 0; i < len(b); i += 4 {
				b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
			}
			ip, _ := netip.AddrFromSlice(b)
			r[side+"_address"] = ip.String()
			p, _ := r[side+"_port"].(string)
			r[side+"_port"], _ = strconv.ParseUint(p, 16, 16)
		}
	}
	return r
}

func procRecords(kind, s string, raw bool) (any, error) {
	out := object{}
	rows := []any{}
	for i, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		switch kind {
		case "net-tcp", "net-udp":
			if i > 0 {
				rows = append(rows, procSocket(kind, strings.Fields(strings.ReplaceAll(line, ":", " ")), raw))
			}
		case "net-wireless":
			if i > 1 && len(f) >= 11 {
				f[0] = strings.TrimSuffix(f[0], ":")
				r := procFields("_interface status quality_link quality_level quality_noise discarded_nwid discarded_crypt discarded_frag discarded_retry discarded_misc missed_beacon", f, raw)
				if !raw {
					r["status"], _ = strconv.ParseUint(f[1], 16, 64)
					for i, k := range []string{"quality_link", "quality_level", "quality_noise"} {
						r[k+"_updated"] = strings.HasSuffix(f[i+2], ".")
						r[k] = number(strings.TrimSuffix(f[i+2], "."), false)
					}
				}
				rows = append(rows, r)
			}
		case "consoles":
			_, tail, _ := strings.Cut(line, "(")
			flags, dev, _ := strings.Cut(tail, ")")
			r := procFields("major minor", strings.Split(strings.TrimSpace(dev), ":"), raw)
			r["device"], r["operations"], r["flags"] = f[0], f[1], flags
			for key, val := range map[string]string{"flags_list": flags, "operations_list": f[1]} {
				labels := []string{}
				for _, c := range val {
					if v := map[rune]string{'E': "enabled", 'C': "preferred", 'p': "printk buffer", 'W': "write", 'R': "read", 'U': "unblank", 'B': "boot", 'a': "anytime"}[c]; v != "" {
						labels = append(labels, v)
					}
				}
				r[key] = labels
			}
			rows = append(rows, r)
		case "stat":
			k := f[0]
			if strings.HasPrefix(k, "cpu") {
				out[k] = procFields("user nice system idle iowait irq softirq steal guest guest_nice", f[1:], false)
				continue
			}
			if key := map[string]string{"intr": "interrupts", "ctxt": "context_switches", "btime": "boot_time", "procs_running": "processes_running", "procs_blocked": "processes_blocked"}[k]; key != "" {
				k = key
			}
			if k == "preempt" {
				continue
			}
			if len(f) > 2 {
				out[k] = procNumbers(f[1:], false)
			} else {
				out[k] = number(f[1], false)
			}
		case "pid-numa-maps", "vmallocinfo":
			r := procFields("_address _policy", f, true)
			if kind == "vmallocinfo" {
				a, b, _ := strings.Cut(f[0], "-")
				r = object{"start": a, "end": b, "size": number(f[1], raw)}
			}
			if strings.HasSuffix(line, "unpurged vm_area") {
				r["caller"] = "unpurged vm_area"
				r["options"] = []string{}
				rows = append(rows, r)
				continue
			}
			for _, tok := range f[2:] {
				if k, v, ok := strings.Cut(tok, "="); ok {
					r[k] = number(v, raw)
				} else if strings.Contains(tok, "+") {
					r["caller"] = tok
				} else {
					r["options"] = append(entries(r["options"]), tok)
				}
			}
			rows = append(rows, r)
		case "pagetypeinfo":
			switch f[0] {
			case "Page":
				out["page_block_order"] = number(f[len(f)-1], false)
			case "Pages":
				out["pages_per_block"] = number(f[len(f)-1], false)
			case "Node":
				if len(f) > 6 {
					r := object{"node": number(strings.TrimSuffix(f[1], ","), false), "zone": strings.TrimSuffix(f[3], ",")}
					k := "num_blocks_type"
					if f[4] == "type" {
						k = "free_pages"
						r["type"] = f[5]
						r["free"] = procNumbers(f[6:], false)
					} else {
						for key, v := range procFields("unmovable movable reclaimable high_atomic isolate", f[4:], false) {
							r[key] = v
						}
					}
					out[k] = append(entries(out[k]), r)
				}
			}
		default:
			return nil, errProcUnknown
		}
	}
	if kind == "stat" || kind == "pagetypeinfo" {
		return out, nil
	}
	return rows, nil
}
func zoneRecords(s string) []any {
	rows := []any{}
	var node, zone, current object
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if f[0] == "Node" && len(f) >= 4 {
			id := number(strings.TrimSuffix(f[1], ","), false)
			if node == nil || node["node"] != id {
				node = object{"node": id}
				rows = append(rows, node)
			}
			zone = object{}
			node[f[3]] = zone
			current = node
			continue
		}
		if current == nil || f[0] == "per-node" {
			continue
		}
		switch f[0] {
		case "pages":
			current = object{}
			zone["pages"] = current
			f = f[1:]
		case "cpu:":
			current = object{}
			zone["pagesets"] = append(entries(zone["pagesets"]), current)
		case "protection:":
			current["protection"] = procNumbers(strings.Fields(strings.NewReplacer("(", "", ")", "", ",", " ").Replace(strings.Join(f[1:], " "))), false)
			continue
		}
		key := strings.TrimSuffix(strings.Join(f[:len(f)-1], " "), ":")
		current[key] = number(f[len(f)-1], false)
	}
	return rows
}
