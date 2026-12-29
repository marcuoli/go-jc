package jc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

var timingToken = regexp.MustCompile("([0-9.:?]+)(user|system|elapsed|%CPU|avgtext|avgdata|maxresident|inputs|outputs|major|minor|swaps)")
var timingKeys = map[string]string{"user": "user_time", "system": "system_time", "sys": "system_time", "real": "real_time", "elapsed": "elapsed_time", "%CPU": "cpu_percent", "avgtext": "average_shared_text", "avgdata": "average_unshared_data_size", "maxresident": "maximum_resident_set_size", "inputs": "block_input_operations", "outputs": "block_output_operations", "major": "major_pagefaults", "minor": "minor_pagefaults", "swaps": "swaps", "percent_of_cpu_this_job_got": "cpu_percent", "file_system_inputs": "block_input_operations", "file_system_outputs": "block_output_operations", "socket_messages_sent": "messages_sent", "socket_messages_received": "messages_received"}

func parseTiming(ctx context.Context, b []byte, o Options) (any, error) {
	r := object{}
	set := func(k, v string) {
		if name := timingKeys[k]; name != "" {
			k = name
		}
		if o.Raw && k == "command_being_timed" {
			r[k] = v
			return
		}
		v = strings.Trim(v, "\"%")
		switch k {
		case "user_time", "system_time", "real_time":
			r[k] = rate(v, o.Raw)
		case "cpu_percent":
			r[k] = raidNumber(v, o.Raw)
			if v == "?" {
				r[k] = nil
			}
		case "elapsed_time":
			r[k] = v
			if o.Raw {
				return
			}
			clock, frac, _ := strings.Cut(v, ".")
			parts := strings.Split(clock, ":")
			if len(parts) == 2 {
				parts = append([]string{"0"}, parts...)
			}
			if len(parts) != 3 {
				return
			}
			total := 0
			for j, k := range []string{"hours", "minutes", "seconds"} {
				n, _ := strconv.Atoi(parts[j])
				r["elapsed_time_"+k] = n
				total = total*60 + n
			}
			cs, _ := strconv.Atoi((frac + "00")[:2])
			r["elapsed_time_centiseconds"] = cs
			r["elapsed_time_total_seconds"] = rate(strconv.Itoa(total)+"."+(frac + "00")[:2], false)
		case "average_shared_text", "command_being_timed":
			r[k] = v
		default:
			r[k] = number(v, o.Raw)
		}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		f := strings.Fields(s)
		if len(f) < 2 {
			continue
		}
		if k, v, ok := strings.Cut(s, ": "); ok {
			k, _, _ = strings.Cut(k, " (")
			set(fieldKey(k), strings.TrimSpace(v))
			continue
		}
		if matches := timingToken.FindAllStringSubmatch(s, -1); len(matches) > 0 {
			for _, m := range matches {
				set(m[2], m[1])
			}
			continue
		}
		if f[1] == "real" && len(f) == 6 {
			for i := 0; i < 6; i += 2 {
				set(f[i+1], f[i])
			}
			continue
		}
		if f[0] == "real" || f[0] == "user" || f[0] == "sys" {
			set(f[0], f[1])
			continue
		}
		if _, e := strconv.Atoi(f[0]); e == nil {
			set(fieldKey(strings.Join(f[1:], " ")), f[0])
		}
	}
	return r, nil
}
