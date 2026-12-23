package jc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var pingStart = regexp.MustCompile("^PING .*?\\(([^)]+)\\) ([0-9]+)")
var pingReply = regexp.MustCompile("^([0-9]+) bytes from (?:[^ ]+ )?\\(?([^ )]+)\\)?: icmp_seq=([0-9]+) ttl=([0-9]+) time[=<]([0-9.]+) ms")
var pingStats = regexp.MustCompile("^([0-9]+) packets transmitted, ([0-9]+) received, ([0-9.]+)% packet loss, time ([0-9]+)ms")
var transfer = regexp.MustCompile("^sent ([0-9,]+) bytes +received ([0-9,]+) bytes +([0-9.,]+) bytes/sec$")
var totals = regexp.MustCompile("^total size is ([0-9,]+) +speedup is ([0-9.]+)")
var fileSize = regexp.MustCompile("^Size: +([0-9]+) +Blocks: +([0-9]+) +IO Block: +([0-9]+) +(.+)$")
var statAccess = regexp.MustCompile("^Access: +\\(([^/]+)/([^)]+)\\) +Uid: +\\( *([0-9]+)/ *([^)]+)\\) +Gid: +\\( *([0-9]+)/ *([^)]+)\\)")

// Preserve the reference's floating-point representation for integral rates.
func rate(s string, raw bool) any {
	if raw {
		return s
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return nil
	}
	value := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.Contains(value, ".") {
		value += ".0"
	}
	return json.Number(value)
}

func monitor(ctx context.Context, name string, r io.Reader, raw bool, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 4<<20)
	var current map[string]any
	var dest, section string
	var size any
	flush := func() error {
		if current == nil {
			return nil
		}
		item := current
		current = nil
		return emit(Record{Data: item})
	}
	for n := 1; scanner.Scan(); n++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		f := strings.Fields(line)
		invalid := fmt.Errorf("unrecognized %s input at line %d", name, n)
		switch name {
		case "ping-s":
			if m := pingStart.FindStringSubmatch(line); m != nil {
				dest = m[1]
				size = number(m[2], raw)
			} else if m := pingReply.FindStringSubmatch(line); m != nil {
				reply := map[string]any{"type": "reply", "destination_ip": dest, "sent_bytes": size, "pattern": nil, "timestamp": nil, "response_bytes": number(m[1], raw), "response_ip": m[2], "icmp_seq": number(m[3], raw), "ttl": number(m[4], raw), "time_ms": rate(m[5], raw), "duplicate": strings.Contains(line, "DUP!")}
				if err := emit(Record{Data: reply}); err != nil {
					return err
				}
			} else if m := pingStats.FindStringSubmatch(line); m != nil {
				current = map[string]any{"type": "summary", "destination_ip": dest, "sent_bytes": size, "pattern": nil, "packets_transmitted": number(m[1], raw), "packets_received": number(m[2], raw), "packet_loss_percent": rate(m[3], raw), "time_ms": rate(m[4], raw), "duplicates": number("0", raw), "errors": nil, "corrupted": nil}
			} else if strings.HasPrefix(line, "rtt ") && current != nil && len(f) >= 4 {
				values := strings.Split(f[3], "/")
				if len(values) != 4 {
					return invalid
				}
				for i, k := range []string{"min", "avg", "max", "stddev"} {
					current["round_trip_ms_"+k] = rate(values[i], raw)
				}
				if err := flush(); err != nil {
					return err
				}
			} else if !strings.HasPrefix(line, "---") {
				return invalid
			}
		case "rsync-s":
			if m := transfer.FindStringSubmatch(line); m != nil {
				current = map[string]any{"type": "summary", "sent": number(strings.ReplaceAll(m[1], ",", ""), raw), "received": number(strings.ReplaceAll(m[2], ",", ""), raw), "bytes_sec": rate(strings.ReplaceAll(m[3], ",", ""), raw)}
			} else if m := totals.FindStringSubmatch(line); m != nil && current != nil {
				current["total_size"] = number(strings.ReplaceAll(m[1], ",", ""), raw)
				current["speedup"] = rate(m[2], raw)
				if err := flush(); err != nil {
					return err
				}
			}
		case "stat-s":
			if strings.HasPrefix(line, "File:") {
				if err := flush(); err != nil {
					return err
				}
				current = map[string]any{"file": strings.TrimSpace(line[5:])}
			} else if m := fileSize.FindStringSubmatch(line); m != nil && current != nil {
				current["size"] = number(m[1], raw)
				current["blocks"] = number(m[2], raw)
				current["io_blocks"] = number(m[3], raw)
				current["type"] = m[4]
			} else if current != nil && f[0] == "Device:" && len(f) >= 6 {
				current["device"] = f[1]
				current["inode"] = number(f[3], raw)
				current["links"] = number(f[5], raw)
			} else if m := statAccess.FindStringSubmatch(line); current != nil && m != nil {
				for i, key := range []string{"access", "flags", "uid", "user", "gid", "group"} {
					current[key] = m[i+1]
					if key == "uid" || key == "gid" {
						current[key] = number(m[i+1], raw)
					}
				}
			} else if current != nil && (f[0] == "Access:" || f[0] == "Modify:" || f[0] == "Change:" || f[0] == "Birth:") {
				key := strings.ToLower(strings.TrimSuffix(f[0], ":")) + "_time"
				s := strings.TrimSpace(line[len(f[0]):])
				current[key] = s
				if raw {
					continue
				}
				current[key+"_epoch"] = nil
				current[key+"_epoch_utc"] = nil
				if s == "-" {
					current[key] = nil
					continue
				}
				ts, err := time.Parse("2006-01-02 15:04:05 -0700", s)
				if err != nil {
					return invalid
				}
				current[key+"_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, time.Local).Unix()
				current[key+"_epoch_utc"] = ts.Unix()
			} else {
				return invalid
			}
		case "nfsiostat-s":
			if device, mount, ok := strings.Cut(line, " mounted on "); ok {
				if err := flush(); err != nil {
					return err
				}
				current = map[string]any{"filesystem": device, "mount": strings.TrimSuffix(mount, ":")}
				section = ""
			} else if current == nil {
				return invalid
			} else if f[0] == "ops/s" {
				section = "ops"
			} else if f[0] == "read:" || f[0] == "write:" {
				section = strings.TrimSuffix(f[0], ":")
			} else if section == "ops" && len(f) == 2 {
				current["ops_sec"] = rate(f[0], raw)
				current["rpc_bklog"] = rate(f[1], raw)
			} else if (section == "read" || section == "write") && len(f) >= 7 {
				row := map[string]any{"ops_sec": rate(f[0], raw), "kb_sec": rate(f[1], raw), "kb_op": rate(f[2], raw), "retrans": number(f[3], raw), "retrans_percent": rate(strings.Trim(f[4], "()%"), raw), "avg_rtt_ms": rate(f[5], raw), "avg_exe_ms": rate(f[6], raw)}
				current[section] = row
			} else {
				return invalid
			}
		default:
			return errors.New("unsupported monitor stream")
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return flush()
}
