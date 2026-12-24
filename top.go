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
var procColumns = map[string]string{"PID": "pid", "USER": "user", "PR": "priority", "NI": "nice", "VIRT": "virtual_mem", "RES": "resident_mem", "SHR": "shared_mem", "S": "status", "%CPU": "percent_cpu", "%MEM": "percent_mem", "TIME+": "time_hundredths", "COMMAND": "command"}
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
		case "VIRT", "RES", "SHR":
			unit := "k"
			if strings.ContainsAny(s, "kmgtp") {
				unit = s[len(s)-1:]
				s = s[:len(s)-1]
			}
			row[key] = rate(s, false)
			row[key+"_unit"] = unit
			row[key+"_bytes"] = dfBytes(s + strings.ToUpper(unit))
		default:
			row[key] = decimal(s, false)
		}
	}
	return row
}
func streamTop(ctx context.Context, r io.Reader, raw bool, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 4<<20)
	var row map[string]any
	var columns []string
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
		if f[0] == "top" {
			if row != nil {
				if err := emit(Record{Data: row}); err != nil {
					return err
				}
			}
			m := topHeader.FindStringSubmatch(line)
			if m == nil {
				return invalid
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
		if row == nil {
			return invalid
		}
		if f[0] == "PID" {
			columns = f
			row["processes"] = []any{}
			continue
		}
		if columns != nil {
			if len(f) < len(columns) {
				return invalid
			}
			last := len(columns) - 1
			f[last] = strings.Join(f[last:], " ")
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
			return invalid
		}
		values := topValues.FindAllString(line, -1)
		if len(values) != len(keys) {
			return invalid
		}
		for i, key := range keys {
			row[key] = decimal(values[i], raw)
			if !raw && len(keys) == 4 {
				row[key+"_bytes"] = dfBytes(values[i] + strings.ToUpper(f[0][:1]))
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if row != nil {
		return emit(Record{Data: row})
	}
	return nil
}
