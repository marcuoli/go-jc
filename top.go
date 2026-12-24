package jc

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

var topHeader = regexp.MustCompile("^top - (\\S+) up (.+), (\\d+) users?, load averages?: ([0-9.]+),? ([0-9.]+),? ([0-9.]+)$")
var durationFields = regexp.MustCompile("^(?:(\\d+) days?, )?(?:(\\d+):)?(\\d+)(?: mins?)?$")
var topValues = regexp.MustCompile("[0-9]+(?:[.][0-9]+)?")
var procColumns = map[string]string{"PID": "pid", "USER": "user", "PR": "priority", "NI": "nice", "VIRT": "virtual_mem", "RES": "resident_mem", "SHR": "shared_mem", "S": "status", "%CPU": "percent_cpu", "%MEM": "percent_mem", "TIME+": "time_hundredths", "COMMAND": "command",
	"PPID": "parent_pid", "UID": "uid", "RUID": "real_uid", "RUSER": "real_user",
	"SUID": "saved_uid", "SUSER": "saved_user", "GID": "gid", "GROUP": "group",
	"PGRP": "pgrp", "TTY": "tty", "TPGID": "tty_process_gid", "SID": "session_id",
	"nTH": "thread_count", "P": "last_used_processor", "TIME": "time", "SWAP": "swap",
	"CODE": "code", "DATA": "data", "nMaj": "major_page_fault_count", "nMin": "minor_page_fault_count",
	"nDRT": "dirty_pages_count", "WCHAN": "sleeping_in_function", "Flags": "flags", "CGROUPS": "cgroups",
	"SUPGIDS": "supplementary_gids", "SUPGRPS": "supplementary_groups", "TGID": "thread_gid", "OOMa": "out_of_mem_adjustment",
	"OOMs": "out_of_mem_score", "ENVIRON": "environment_variables", "vMj": "major_page_fault_count_delta", "vMn": "minor_page_fault_count_delta",
	"USED": "used", "nsIPC": "ipc_namespace_inode", "nsMNT": "mount_namespace_inode", "nsNET": "net_namespace_inode",
	"nsPID": "pid_namespace_inode", "nsUSER": "user_namespace_inode", "nsUTS": "nts_namespace_inode", "LXC": "lxc_container_name",
	"RSan": "resident_anon_mem", "RSfd": "resident_file_backed_mem", "RSlk": "resident_locked_mem", "RSsh": "resident_shared_mem",
	"CGNAME": "control_group_name", "NU": "numa_node"}
var procStates = map[string]string{"S": "sleeping", "R": "running", "D": "uninterruptible sleep", "Z": "zombie", "T": "stopped", "I": "idle"}

func topProcess(columns, f []string, raw bool) map[string]any {
	row := map[string]any{}
	for j, label := range columns {
		s := f[j]
		key := procColumns[label]
		if raw || key == "" {
			row[label] = s
			continue
		}
		switch label {
		case "S":
			row[key] = procStates[s]
		case "USER", "TIME+", "COMMAND":
			row[key] = s
		case "%CPU", "%MEM":
			row[key] = rate(s, false)
		case "WCHAN", "LXC", "CGNAME", "CGROUPS", "Flags", "TTY", "GROUP", "RUSER", "SUSER", "TIME":
			if s == "-" {
				row[key] = nil
			} else {
				row[key] = s
			}
		case "SUPGIDS", "SUPGRPS", "ENVIRON":
			var vals []any
			if s != "-" {
				vals = []any{}
			}
			split := ","
			if label == "ENVIRON" {
				split = " "
			}
			for _, v := range strings.Split(s, split) {
				if v == "-" || strings.HasSuffix(v, "+") {
					continue
				}
				if label == "SUPGIDS" {
					vals = append(vals, number(v, false))
				} else {
					vals = append(vals, v)
				}
			}
			row[key] = vals
		case "VIRT", "RES", "SHR", "SWAP", "CODE", "DATA", "USED":
			unit := "k"
			if strings.ContainsAny(s, "kmgtp") {
				unit = s[len(s)-1:]
				s = s[:len(s)-1]
			}
			row[key] = rate(s, false)
			row[key+"_unit"] = unit
			row[key+"_bytes"] = dfBytes(s + strings.ToUpper(unit))
		default:
			row[key] = dfBytes(s)
		}
	}
	return row
}

// top aligns values at both edges. Work from the right to avoid
// splitting a command or environment value that contains spaces.
func rawTopProcess(columns []string, spans [][]int, line string) object {
	offsets := displayColumns(line)
	end := len(line)
	row := object{}
	for i := len(columns) - 1; i >= 0; i-- {
		start := 0
		if i > 0 {
			if spans[i][0] >= len(offsets) {
				row[columns[i]] = nil
				continue
			}
			start = min(end, offsets[min(len(offsets)-1, spans[i][0])])
			for start > 0 && line[start-1] != ' ' && line[start-1] != '\t' {
				start--
			}
		}
		row[columns[i]] = nullable(strings.TrimSpace(line[start:end]))
		end = max(0, start-1)
	}
	return row
}

func streamTop(ctx context.Context, r io.Reader, o Options, emit func(Record) error) error {
	raw := o.Raw
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 4<<20)
	var row map[string]any
	var columns []string
	var spans [][]int
	var sampleHeader string
	var rejected error
samples:
	for n := 1; scanner.Scan(); n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := strings.Fields(scanner.Text())
		if len(f) == 0 {
			continue
		}
		line := strings.Join(f, " ")
		invalid := fmt.Errorf("unsupported top layout at line %d", n)
		if f[0] == "top" && (columns == nil || topHeader.MatchString(line)) {
			if rejected != nil {
				// jc reports the line triggering a flush (the next header). Retain
				// the failed sample's own header on the SDK error as well.
				if err := o.rejected(scanner.Text(), &SampleError{Header: sampleHeader, Err: rejected}); err != nil {
					return err
				}
			} else if row != nil {
				if err := emit(Record{Data: row}); err != nil {
					return err
				}
			}
			row = nil
			sampleHeader, rejected = scanner.Text(), nil
			m := topHeader.FindStringSubmatch(line)
			if m == nil {
				if err := o.rejected(scanner.Text(), invalid); err != nil {
					return err
				}
				continue samples
			}
			columns = nil
			row = map[string]any{"time": m[1], "uptime": m[2], "users": number(m[3], raw), "load_1m": rate(m[4], raw), "load_5m": rate(m[5], raw), "load_15m": rate(m[6], raw)}
			if d := durationFields.FindStringSubmatch(m[2]); !raw && d != nil {
				days, _ := strconv.Atoi(d[1])
				hours, _ := strconv.Atoi(d[2])
				minutes, _ := strconv.Atoi(d[3])
				row["uptime_days"] = days
				row["uptime_hours"] = hours
				row["uptime_minutes"] = minutes
				row["uptime_total_seconds"] = (days*24+hours)*3600 + minutes*60
			}
			continue
		}
		if rejected != nil {
			continue
		}
		if row == nil {
			if err := o.rejected(scanner.Text(), invalid); err != nil {
				return err
			}
			continue samples
		}
		if columns == nil && (f[0] == "PID" || f[0] == "COMMAND") {
			columns = f
			spans = columnWord.FindAllStringIndex(scanner.Text(), -1)
			row["processes"] = []any{}
			continue
		}
		if columns != nil {
			if raw && len(spans) == len(columns) {
				row["processes"] = append(row["processes"].([]any), rawTopProcess(columns, spans, scanner.Text()))
				continue
			}
			if len(f) < len(columns) {
				if err := o.rejected(scanner.Text(), invalid); err != nil {
					return err
				}
				continue samples
			}
			// Consume free-form columns without shifting the numeric suffix.
			for j, k := range columns {
				if len(f) <= len(columns) {
					break
				}
				if k != "COMMAND" && k != "ENVIRON" {
					continue
				}
				end := j + 1
				limit := j + 1 + len(f) - len(columns)
				if j == len(columns)-1 || k == "ENVIRON" {
					end = limit
				} else {
					for end < limit {
						if _, e := strconv.Atoi(f[end]); e == nil {
							break
						}
						end++
					}
				}
				f[j] = strings.Join(f[j:end], " ")
				f = append(f[:j+1], f[end:]...)
			}
			if !raw {
				for i, k := range columns {
					if k == "S" && procStates[f[i]] == "" {
						// A bad state invalidates this sample. Resume at the next header.
						rejected = fmt.Errorf("KeyError: '%s'", f[i])
						if o.recoverLine == nil || o.Strict {
							return rejected
						}
						continue samples
					}
				}
			}
			row["processes"] = append(row["processes"].([]any), topProcess(columns, f, raw))
			continue
		}
		var keys []string
		switch {
		case f[0] == "Tasks:":
			keys = []string{"tasks_total", "tasks_running", "tasks_sleeping", "tasks_stopped", "tasks_zombie"}
		case strings.HasPrefix(f[0], "%Cpu"):
			keys = []string{"cpu_user", "cpu_sys", "cpu_nice", "cpu_idle", "cpu_wait", "cpu_hardware", "cpu_software", "cpu_steal"}
		case len(f) > 1 && strings.HasPrefix(f[1], "Mem"):
			keys = []string{"mem_total", "mem_free", "mem_used", "mem_buff_cache"}
			row["mem_unit"] = f[0]
		case len(f) > 1 && strings.HasPrefix(f[1], "Swap"):
			keys = []string{"swap_total", "swap_free", "swap_used", "mem_available"}
			row["swap_unit"] = f[0]
		default:
			if err := o.rejected(scanner.Text(), invalid); err != nil {
				return err
			}
			continue samples
		}
		values := topValues.FindAllString(line, -1)
		if len(values) == 6 && f[0] == "Tasks:" {
			values = append(values[:3], values[4:]...)
		}
		if len(values) != len(keys) {
			if err := o.rejected(scanner.Text(), invalid); err != nil {
				return err
			}
			continue samples
		}
		for i, key := range keys {
			if strings.HasPrefix(key, "tasks_") {
				row[key] = number(values[i], raw)
			} else {
				row[key] = rate(values[i], raw)
			}
			if !raw && len(keys) == 4 {
				row[key+"_bytes"] = dfBytes(values[i] + strings.ToUpper(f[0][:1]))
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if rejected != nil {
		return o.rejected(sampleHeader, &SampleError{Header: sampleHeader, Err: rejected})
	}
	if row != nil {
		return emit(Record{Data: row})
	}
	return nil
}

// SampleError identifies the rejected top sample even when the next
// sample's header triggered delivery to WithStreamRecovery.
type SampleError struct {
	Header string
	Err    error
}

func (e *SampleError) Error() string { return e.Err.Error() }
func (e *SampleError) Unwrap() error { return e.Err }
