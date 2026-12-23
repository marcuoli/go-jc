package jc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

var memoryFields = map[string]string{
	"r": "runnable_procs", "b": "uninterruptible_sleeping_procs", "swpd": "virtual_mem_used",
	"free": "free_mem", "buff": "buffer_mem", "cache": "cache_mem", "inact": "inactive_mem", "active": "active_mem",
	"si": "swap_in", "so": "swap_out", "bi": "blocks_in", "bo": "blocks_out", "in": "interrupts", "cs": "context_switches",
	"us": "user_time", "sy": "system_time", "id": "idle_time", "wa": "io_wait_time", "st": "stolen_time",
}
var metricName = strings.NewReplacer("%", "percent_", "/", "_", ":", "", "-", "_")

// Each header replaces the active layout. iostat interleaves CPU and
// device reports. Repeated headers are common in long-running captures.
func performance(ctx context.Context, name string, r io.Reader, raw bool, emit func(Record) error) error {
	input := bufio.NewScanner(contextReader{ctx, r})
	input.Buffer(nil, 4<<20)
	var columns []string
	kind := ""
	for line := 1; input.Scan(); line++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := strings.Fields(input.Text())
		if len(f) == 0 || f[0] == "Linux" || f[0] == "procs" {
			continue
		}
		header := false
		switch name {
		case "vmstat-s":
			header = f[0] == "r" && len(f) > 1 && f[1] == "b"
		case "iostat-s":
			if f[0] == "avg-cpu:" {
				kind = "cpu"
				f = f[1:]
				header = true
			}
			if len(f) > 0 && strings.TrimSuffix(f[0], ":") == "Device" {
				kind = "device"
				header = true
			}
		case "mpstat-s":
			if len(f) > 1 && (f[1] == "AM" || f[1] == "PM") {
				f[0] += " " + f[1]
				f = append(f[:1], f[2:]...)
			}
			if len(f) > 1 && f[1] == "CPU" {
				header = true
				kind = "cpu"
				f[0] = "time"
			}
		case "pidstat-s":
			if f[0] == "#" {
				f = f[1:]
				header = true
			}
		}
		if header {
			columns = make([]string, len(f))
			for j, key := range f {
				if name == "vmstat-s" {
					columns[j] = memoryFields[key]
					if columns[j] == "" {
						columns[j] = key
					}
				} else {
					columns[j] = metricName.Replace(strings.ToLower(key))
				}
			}
			continue
		}
		if len(columns) == 0 {
			return fmt.Errorf("missing %s header before line %d", name, line)
		}
		if len(f) > len(columns) && columns[len(columns)-1] == "command" {
			i := len(columns) - 1
			f = append(f[:i], strings.Join(f[i:], " "))
		}
		if len(f) != len(columns) {
			return fmt.Errorf("unexpected %s column count on line %d", name, line)
		}
		row := map[string]any{}
		if kind != "" {
			row["type"] = kind
		}
		if name == "vmstat-s" {
			for _, k := range memoryFields {
				row[k] = nil
			}
			row["timestamp"] = nil
			row["timezone"] = nil
		}
		for i, k := range columns {
			if k == "command" || k == "device" {
				row[k] = f[i]
			} else {
				row[k] = decimal(f[i], raw)
			}
		}
		if err := emit(Record{Data: row}); err != nil {
			return err
		}
	}
	return input.Err()
}

func streamLS(ctx context.Context, r io.Reader, raw bool, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := strings.Fields(scanner.Text())
		if len(f) == 0 || f[0] == "total" {
			continue
		}
		if len(f) < 9 || len(f[0]) < 10 {
			return errors.New("expected ls -l output")
		}
		filename := strings.Join(f[8:], " ")
		row := map[string]any{"flags": f[0], "links": number(f[1], raw), "owner": f[2], "group": f[3], "size": number(f[4], raw), "date": strings.Join(f[5:8], " "), "filename": filename}
		if strings.HasPrefix(f[0], "l") {
			if file, target, ok := strings.Cut(filename, " -> "); ok {
				row["filename"] = file
				row["link_to"] = target
			}
		}
		if err := emit(Record{Data: row}); err != nil {
			return err
		}
	}
	return scanner.Err()
}
