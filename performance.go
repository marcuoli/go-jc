package jc

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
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
func performance(ctx context.Context, name string, r io.Reader, opts Options, emit func(Record) error) error {
	raw := opts.Raw
	disk := false
	zone := ""
	input := bufio.NewScanner(contextReader{ctx, r})
	input.Buffer(nil, 4<<20)
	var epochWidth int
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
			if strings.Trim(f[0], "-") == "procs" {
				continue
			}
			if strings.Trim(f[0], "-") == "disk" {
				disk = true
				continue
			}
			if disk && f[0] == "total" {
				columns = strings.Fields("disk total_reads merged_reads sectors_read reading_ms total_writes merged_writes sectors_written writing_ms current_io io_seconds")
				if len(f) > 10 {
					zone = f[10]
				}
				continue
			}
			header = f[0] == "r" && len(f) > 1 && f[1] == "b"
			if header && len(f) > 17 {
				zone = f[len(f)-1]
				f = f[:len(f)-1]
			}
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
			if len(f) > 1 && (f[1] == "CPU" || f[1] == "NODE") {
				header = true
				kind = "cpu"
				f[0] = "time"
				if len(f) > 2 && f[2] != "%usr" {
					kind = "interrupts"
				}
			}
		case "pidstat-s":
			if opts.buffered && len(columns) > 0 && f[0] != "#" && (len(f) < len(columns) || len(f[0]) < epochWidth || strings.Trim(f[0], "0123456789") != "") {
				return fmt.Errorf("not pidstat data on line %d", line)
			}
			if !opts.buffered && f[0] != "#" {
				if len(columns) == 0 {
					continue
				}
				// A short timestamp may be a continuation of a multiline process name.
				if len(f[0]) < epochWidth || strings.Trim(f[0], "0123456789") != "" {
					if err := opts.rejected(input.Text(), fmt.Errorf("invalid pidstat time on line %d", line)); err != nil {
						return err
					}
					continue
				}
			}
			if f[0] == "#" && f[len(f)-1] != "Command" {
				continue
			}
			if f[0] == "#" {
				epochWidth = 0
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
			if name == "mpstat-s" && !opts.buffered {
				continue
			}
			if err := opts.rejected(input.Text(), fmt.Errorf("missing %s header before line %d", name, line)); err != nil {
				return err
			}
			continue
		}
		if len(f) > len(columns) && columns[len(columns)-1] == "command" {
			i := len(columns) - 1
			f = append(f[:i], strings.Join(f[i:], " "))
		}
		var stamp string
		if zone != "" && len(f) == len(columns)+2 {
			stamp = strings.Join(f[len(columns):], " ")
			f = f[:len(columns)]
		}
		if len(f) != len(columns) && !(name == "pidstat-s" && !opts.buffered && len(f)+1 == len(columns)) {
			if err := opts.rejected(input.Text(), fmt.Errorf("unexpected %s column count on line %d", name, line)); err != nil {
				return err
			}
			continue
		}
		row := map[string]any{}
		if kind != "" {
			row["type"] = kind
		}
		if name == "vmstat-s" && !disk {
			for _, k := range memoryFields {
				row[k] = nil
			}
			row["timestamp"] = nil
			row["timezone"] = nil
		}
		if disk {
			row["timestamp"], row["timezone"] = nil, nil
		}
		if stamp != "" {
			row["timestamp"], row["timezone"] = stamp, zone
			if !raw {
				if dt, e := time.ParseInLocation(time.DateTime, stamp, opts.Location); e == nil {
					row["epoch"] = dt.Unix()
					row["epoch_utc"] = nil
					if zone == "UTC" {
						u, _ := time.Parse(time.DateTime, stamp)
						row["epoch_utc"] = u.Unix()
					}
				}
			}
		}
		if name == "pidstat-s" && epochWidth == 0 {
			epochWidth = len(f[0])
		}
		for i, k := range columns[:len(f)] {
			if k == "command" || k == "device" || k == "disk" || name == "mpstat-s" && (k == "cpu" || k == "time" || k == "node") {
				row[k] = f[i]
			} else if strings.Contains(f[i], ".") {
				row[k] = rate(f[i], raw)
			} else {
				row[k] = decimal(f[i], raw)
			}
		}
		if name == "mpstat-s" && f[0] == "Average:" {
			delete(row, "time")
			row["average"] = true
			// jc reads the average identifier after the 13-character time field.
			// Strict callers should reject shifted columns instead of losing digits.
			if len(input.Text()) > 13 && row["cpu"] != nil {
				fields := strings.Fields(input.Text()[13:])
				if len(fields) > 0 {
					if opts.Strict && row["cpu"] != fields[0] {
						return fmt.Errorf("shifted mpstat CPU identifier on line %d", line)
					}
					row["cpu"] = fields[0]
				}
			}
		}
		if err := emit(Record{Data: row}); err != nil {
			return err
		}
	}
	return input.Err()
}

var lsEntry = regexp.MustCompile("^(\\S{10,12}) +([0-9?]+) +(\\S+) +(\\S+) +(?:(\\d+), +(\\d+)|(\\S+)) +(\\w{3} +\\d+ +[0-9:]+|\\d{4}-\\d\\d-\\d\\d +\\d\\d:\\d\\d(?::[0-9.]+ +[-+]\\d{4})?|[-+]?\\d+|\\?) (.*)$")
var lsTotal = regexp.MustCompile("^total +[0-9.?]+[A-Za-z]*$")

func lsRecord(m []string, o Options) object {
	row := object{"flags": m[1], "links": raidNumber(m[2], o.Raw), "owner": m[3], "group": m[4], "filename": m[9], "date": strings.Join(strings.Fields(m[8]), " ")}
	if m[5] != "" {
		row["major_number"], row["minor_number"] = number(m[5], o.Raw), number(m[6], o.Raw)
	} else {
		row["size"] = m[7]
		if !o.Raw {
			whole, _, _ := strings.Cut(m[7], ".")
			row["size"] = raidNumber(strings.TrimRight(whole, "KMGTPB"), false)
		}
	}
	if m[8] == "?" {
		row["size"], row["links"] = nil, nil
		row["date"], row["owner"], row["group"] = nil, nil, nil
	} else if !o.Raw && strings.Contains("0123456789-", m[8][:1]) {
		row["epoch"], row["epoch_utc"] = nil, nil
		if stamp, e := time.ParseInLocation("2006-01-02 15:04", m[8], o.Location); e == nil {
			row["epoch"] = stamp.Unix()
		} else if stamp, e := time.Parse("2006-01-02 15:04:05 -0700", m[8]); e == nil {
			if !o.buffered {
				stamp = time.Date(stamp.Year(), stamp.Month(), stamp.Day(), stamp.Hour(), stamp.Minute(), stamp.Second(), 0, o.Location)
			}
			row["epoch"] = stamp.Unix()
		}
	}
	if m[1][0] == 'l' {
		if file, dest, ok := strings.Cut(m[9], " -> "); ok {
			row["filename"], row["link_to"] = file, dest
		}
	}
	return row
}

func streamLS(ctx context.Context, r io.Reader, o Options, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 4<<20)
	parent := ""
	var pending object
	blanks := 0
	// A filename may itself resemble an ls -l row. Inspect a bounded prefix
	// before deciding whether plain names or long listings follow.
	var prefix []string
	long, plain := false, false
	for len(prefix) < 32 && scanner.Scan() {
		s := scanner.Text()
		prefix = append(prefix, s)
		if s == "" || lsTotal.MatchString(s) {
			continue
		}
		if lsEntry.MatchString(s) {
			long = true
			if len(prefix) >= 3 || lsTotal.MatchString(prefix[0]) {
				break
			}
			continue
		}
		if !strings.HasSuffix(s, ":") {
			plain = true
			break
		}
	}
	if plain && len(prefix) > 0 && !lsTotal.MatchString(prefix[0]) {
		long = false
	}
	flush := func() error {
		if pending == nil {
			return nil
		}
		err := emit(Record{Data: pending})
		pending = nil
		return err
	}
	for len(prefix) > 0 || scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scanner.Text()
		if len(prefix) > 0 {
			line = prefix[0]
			prefix = prefix[1:]
		}
		if line == "" {
			blanks++
			continue
		}
		if strings.HasSuffix(line, ":") && (blanks > 0 || pending == nil && !lsEntry.MatchString(line)) {
			if err := flush(); err != nil {
				return err
			}
			parent = strings.TrimSuffix(line, ":")
			blanks = 0
			continue
		}
		if pending == nil && long && lsTotal.MatchString(line) {
			continue
		}
		m := lsEntry.FindStringSubmatch(line)
		if !o.buffered && m == nil && (!long || lsTotal.MatchString(line) || strings.HasSuffix(line, ":")) {
			if err := flush(); err != nil {
				return err
			}
			if err := o.rejected(line, fmt.Errorf("expected an ls -l record")); err != nil {
				return err
			}
			continue
		}
		if !o.buffered && m != nil {
			long = true
		}
		if !long {
			m = nil
		}
		if m == nil && long && pending != nil {
			k := "filename"
			if pending["link_to"] != nil {
				k = "link_to"
			}
			pending[k] = asText(pending[k]) + strings.Repeat("\n", blanks+1) + line
			blanks = 0
			continue
		}
		if blanks > 0 && pending != nil && long {
			pending["filename"] = asText(pending["filename"]) + strings.Repeat("\n", blanks)
		}
		if err := flush(); err != nil {
			return err
		}
		if m != nil {
			pending = lsRecord(m, o)
			long = true
		} else {
			pending = object{"filename": line}
		}
		if parent != "" {
			pending["parent"] = parent
		}
		blanks = 0
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if o.buffered && blanks > 0 && pending != nil && long {
		pending["filename"] = asText(pending["filename"]) + strings.Repeat("\n", blanks)
	}
	return flush()
}
