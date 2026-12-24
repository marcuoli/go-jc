package jc

import (
	"bufio"
	"bytes"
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

var pingStart = regexp.MustCompile(`^PING\s+([^(]*)\((?:[^(]*\()?([^) ]+)\)+(:?)(?: from \S+ .*?:)?\s+(\d+)`)
var pingReply = regexp.MustCompile(`^(\d+) bytes from (?:.* \()?([^ )]+)\)?[:,] (?:icmp_)?(?:seq|req)=(\d+)(?: (?:ttl|hlim)=(\d+))?(?: time[=<]([0-9.]+) ms)?`)
var pingStats = regexp.MustCompile(`^(\d+) packets transmitted, (\d+) (?:packets )?received, (.*?)([0-9.]+)% packet loss(?:, time (\d+)ms)?`)
var ping6Start = regexp.MustCompile(`^PING6\((\d+)=.*?\) (\S+) --> (\S+)`)
var pingError = regexp.MustCompile(`^From (?:\S+ )?\(?([^ )]+)\)? icmp_seq=(\d+) (.+)`)
var pingDetail = regexp.MustCompile(`^(\d+) bytes from (?:\S+ )?\(?([^ )]+)\)?: (.+)`)
var statBSD = regexp.MustCompile(`^(\d+) +(\d+) +(\S+) +(\d+) +(\S+) +(\S+) +(\d+) +(\d+) +"([^"]+)" +"([^"]+)" +"([^"]+)" +"([^"]+)" +(\d+) +(\d+) +(\S+) +(.+)$`)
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

func monitor(ctx context.Context, name string, r io.Reader, o Options, emit func(Record) error) error {
	raw := o.Raw
	var filename strings.Builder
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 4<<20)
	// Raw BSD ping retains the line ending on the final RTT field.
	terminated := false
	if name == "ping-s" && raw && !o.buffered {
		scanner.Split(func(data []byte, eof bool) (int, []byte, error) {
			terminated = bytes.IndexByte(data, '\n') >= 0
			return bufio.ScanLines(data, eof)
		})
	}
	var current map[string]any
	var dest, section string
	var size, pattern any
	var bsd bool
	var sequences [65536]bool
	var detail object
	flush := func() error {
		if current == nil {
			return nil
		}
		item := current
		current = nil
		return emit(Record{Data: item})
	}
records:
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
			if detail != nil && f[0] != "Vr" {
				if len(f) == 12 && f[0] == "4" {
					for i, k := range strings.Fields("vr hl tos len id flg off ttl pro cks") {
						if raw && !o.buffered {
							detail[k] = f[i]
						} else if n, e := strconv.ParseUint(f[i], 16, 64); e == nil {
							detail[k] = n
						}
					}
					detail["src"], detail["dst"] = f[10], f[11]
				}
				if err := emit(Record{Data: detail}); err != nil {
					return err
				}
				detail = nil
			}
			if strings.HasPrefix(line, "PATTERN: ") {
				pattern = strings.TrimPrefix(line, "PATTERN: ")
				continue
			}
			if m := pingStart.FindStringSubmatch(line); m != nil {
				dest = m[2]
				size = number(m[4], raw)
				bsd = m[3] == ":"
				continue
			}
			if m := ping6Start.FindStringSubmatch(line); m != nil {
				dest = m[3]
				size = number(m[1], raw)
				bsd = true
				continue
			}
			if dest == "" && !o.buffered && !strings.HasPrefix(line, "WARNING:") {
				if err := o.rejected(scanner.Text(), errors.New("Could not detect ping OS")); err != nil {
					return err
				}
				continue
			}
			if strings.HasPrefix(line, "---") || strings.HasPrefix(line, "pipe ") || strings.HasPrefix(line, "WARNING:") {
				continue
			}
			if m := pingStats.FindStringSubmatch(line); m != nil {
				current = object{"type": "summary", "destination_ip": dest, "sent_bytes": size, "pattern": pattern, "packets_transmitted": number(m[1], raw), "packets_received": number(m[2], raw), "packet_loss_percent": rate(m[4], raw), "duplicates": number("0", raw), "errors": nil, "corrupted": nil}
				if !o.buffered {
					for _, key := range strings.Fields("round_trip_ms_min round_trip_ms_avg round_trip_ms_max round_trip_ms_stddev") {
						current[key] = nil
					}
					if bsd {
						delete(current, "errors")
						delete(current, "corrupted")
					} else {
						current["time_ms"] = nil
					}
				}
				if m[5] != "" {
					current["time_ms"] = rate(m[5], raw)
				}
				for _, extra := range strings.Split(m[3], ",") {
					parts := strings.Fields(extra)
					if len(parts) == 2 {
						current[parts[1]] = number(strings.TrimPrefix(parts[0], "+"), raw)
					}
				}
				continue
			}
			if (f[0] == "rtt" || f[0] == "round-trip") && current != nil && len(f) >= 4 {
				values := strings.Split(f[3], "/")
				if len(values) < 3 || len(values) > 4 {
					if err := o.rejected(scanner.Text(), invalid); err != nil {
						return err
					}
					continue records
				}
				current["round_trip_ms_stddev"] = nil
				for i, k := range []string{"min", "avg", "max", "stddev"} {
					if i < len(values) {
						if raw && o.buffered && i == 2 && len(values) == 3 && len(f) > 4 {
							values[i] += " " + f[4]
						}
						if bsd && terminated && i == len(values)-1 {
							values[i] += "\n"
						}
						current["round_trip_ms_"+k] = rate(values[i], raw)
					}
				}
				if err := flush(); err != nil {
					return err
				}
				continue
			}
			var ts any
			if strings.HasPrefix(line, "[") {
				if stamp, tail, ok := strings.Cut(line, "] "); ok {
					ts = rate(stamp[1:], raw)
					line = tail
				}
			}
			reply := object{"destination_ip": dest, "sent_bytes": size, "pattern": pattern}
			if !bsd {
				reply["timestamp"] = ts
			}
			switch {
			case pingReply.MatchString(line) && (!o.buffered || strings.Contains(line, "icmp_req=") || pingReply.FindStringSubmatch(line)[5] != ""):
				m := pingReply.FindStringSubmatch(line)
				reply["type"] = "reply"
				reply["response_bytes"] = number(m[1], raw)
				reply["response_ip"] = m[2]
				reply["icmp_seq"] = number(m[3], raw)
				reply["ttl"] = number(m[4], raw)
				reply["time_ms"] = rate(m[5], raw)
				if m[5] == "" {
					reply["time_ms"] = nil
				}
				if m[4] == "" {
					reply["ttl"] = nil
				}
				if bsd && !o.buffered {
					break
				}
				reply["duplicate"] = strings.Contains(line, "DUP!")
				if seq, e := strconv.ParseUint(m[3], 10, 16); bsd && e == nil {
					reply["duplicate"] = sequences[seq] || reply["duplicate"] == true
					sequences[seq] = true
				}
			case strings.HasPrefix(line, "no answer yet for icmp_seq=") || strings.HasPrefix(line, "Request timeout for icmp_seq "):
				reply["type"] = "timeout"
				reply["icmp_seq"] = number(line[strings.LastIndexAny(line, " =")+1:], raw)
				if bsd && o.buffered {
					reply["duplicate"] = false
				}
			case pingError.MatchString(line):
				m := pingError.FindStringSubmatch(line)
				if !o.buffered {
					delete(reply, "pattern")
				}
				reply["type"] = strings.ReplaceAll(strings.ToLower(m[3]), " ", "_")
				reply["response_ip"] = m[1]
				reply["icmp_seq"] = number(m[2], raw)
			case strings.Contains(line, " bytes from ") && !pingDetail.MatchString(line):
				if !o.buffered {
					if err := o.rejected(scanner.Text(), invalid); err != nil {
						return err
					}
					continue records
				}
				reply = object{"type": "unparsable_line", "unparsed_line": line}
			case pingDetail.MatchString(line):
				m := pingDetail.FindStringSubmatch(line)
				kind, _, _ := strings.Cut(strings.ToLower(m[3]), "(")
				kind, _, _ = strings.Cut(kind, " mtu =")
				if o.buffered || strings.Contains(kind, "bad code:") {
					kind, _, _ = strings.Cut(kind, ":")
				} else {
					kind = strings.ReplaceAll(kind, ":", "")
				}
				kind = strings.ReplaceAll(strings.TrimSpace(strings.ReplaceAll(kind, ",", "")), " ", "_")
				switch kind {
				case "destination_host_unreachable", "time_to_live_exceeded", "frag_needed_and_df_set", "redirect_type_of_service_and_host", "destination_host_unreachable_for_type_of_service", "communication_prohibited_by_filter", "no_route_to_destination", "destination_administratively_unreachable", "destination_unreachable_beyond_scope", "packet_too_big", "destination_unreachable_bad_code", "destination_unreachable_address_unreachable", "destination_unreachable_no_route", "time_exceeded_hop_limit":
					if !o.buffered {
						if !bsd {
							if err := o.rejected(scanner.Text(), invalid); err != nil {
								return err
							}
							continue records
						}
						reply = object{"type": kind, "response_ip": m[2], "response_bytes": number(m[1], raw), "destination_ip": dest}
						break
					}
					detail = reply
					detail["type"] = kind
					detail["response_ip"] = m[2]
					detail["response_bytes"] = number(m[1], raw)
					continue
				default:
					if !o.buffered {
						if err := o.rejected(scanner.Text(), invalid); err != nil {
							return err
						}
						continue records
					}
					reply = object{"type": "unparsable_line", "unparsed_line": line}
				}
			default:
				continue
			}
			if err := emit(Record{Data: reply}); err != nil {
				return err
			}
		case "stat-s":
			if current != nil && current["size"] == nil && !strings.HasPrefix(line, "Size:") {
				if filename.Len()+len(line) > 4<<20 {
					return invalid
				}
				filename.WriteByte('\n')
				filename.WriteString(scanner.Text())
				continue
			}
			if strings.HasPrefix(line, "File:") {
				if err := flush(); err != nil {
					return err
				}
				filename.Reset()
				filename.WriteString(strings.TrimSpace(line[5:]))
				current = object{}
			} else if m := fileSize.FindStringSubmatch(strings.ReplaceAll(line, "\t", " ")); m != nil && current != nil {
				current["size"] = number(m[1], raw)
				current["blocks"] = number(m[2], raw)
				current["io_blocks"] = number(m[3], raw)
				current["type"] = m[4]
				name := filename.String()
				if m[4] == "symbolic link" {
					if a, z, ok := strings.Cut(name, " -> "); ok {
						name = a
						current["link_to"] = strings.Trim(z, "‘’")
					}
				}
				current["file"] = strings.Trim(name, "‘’")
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
					if err := o.rejected(scanner.Text(), invalid); err != nil {
						return err
					}
					continue records
				}
				current[key+"_epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, o.Location).Unix()
				if strings.HasSuffix(s, "+0000") {
					current[key+"_epoch_utc"] = ts.Unix()
				}
			} else if strings.HasPrefix(line, "Context:") && current != nil {
				// SELinux contexts are omitted from the jc stat schema.
				continue
			} else if m := statBSD.FindStringSubmatch(line); m != nil {
				r := object{}
				for i, k := range strings.Fields("unix_device inode flags links user group rdev size access_time modify_time change_time birth_time block_size blocks unix_flags file") {
					v := m[i+1]
					r[k] = v
					if !raw {
						switch k {
						case "unix_device", "inode", "links", "rdev", "size", "block_size", "blocks":
							r[k] = number(v, false)
						case "access_time", "modify_time", "change_time", "birth_time":
							r[k+"_epoch_utc"] = nil
							r[k+"_epoch"] = nil
							if ts, e := time.ParseInLocation("Jan _2 15:04:05 2006", v, o.Location); e == nil {
								r[k+"_epoch"] = ts.Unix()
							}
						}
					}
				}
				if err := emit(Record{Data: r}); err != nil {
					return err
				}
			} else {
				if err := o.rejected(scanner.Text(), invalid); err != nil {
					return err
				}
				continue records
			}
		case "nfsiostat-s":
			if line == "No NFS mount points were found" {
				continue
			}
			if device, mount, ok := strings.Cut(line, " mounted on "); ok {
				if err := flush(); err != nil {
					return err
				}
				current = map[string]any{"filesystem": device, "mount": strings.TrimSuffix(mount, ":")}
				section = ""
			} else if current == nil {
				if err := o.rejected(line, invalid); err != nil {
					return err
				}
				continue records
			} else if f[0] == "ops/s" {
				section = "ops"
			} else if f[0] == "read:" || f[0] == "write:" || f[0] == "getattr:" || f[0] == "access:" || f[0] == "lookup:" || f[0] == "readdir:" {
				section = strings.TrimSuffix(f[0], ":")
			} else if section == "ops" && len(f) == 2 {
				current["ops_sec"] = rate(f[0], raw)
				current["rpc_bklog"] = rate(f[1], raw)
			} else if section == "ops" && !o.buffered {
				section = ""
				if err := o.rejected(line, fmt.Errorf("ParseError: %v: unexpected number of fields", current["mount"])); err != nil {
					return err
				}
				continue records
			} else if section != "" && section != "ops" && len(f) >= 7 && strings.HasPrefix(f[4], "(") {
				row := map[string]any{"ops_sec": rate(f[0], raw), "kb_sec": rate(f[1], raw), "kb_op": rate(f[2], raw), "retrans": number(f[3], raw), "retrans_percent": rate(strings.Trim(f[4], "()%"), raw), "avg_rtt_ms": rate(f[5], raw), "avg_exe_ms": rate(f[6], raw)}
				if len(f) > 7 {
					row["avg_queue_ms"] = rate(f[7], raw)
				}
				if len(f) > 9 {
					row["errors"] = number(f[8], raw)
					row["errors_percent"] = rate(strings.Trim(f[9], "()%"), raw)
				}
				current[section] = row
				section = ""
			} else {
				if section != "" && section != "ops" && !o.buffered {
					if err := o.rejected(line, fmt.Errorf("ParseError: %v: could not parse %s values", current["mount"], section)); err != nil {
						return err
					}
				}
				section = ""
			}
		default:
			return errors.New("unsupported monitor stream")
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	if detail != nil {
		return emit(Record{Data: detail})
	}
	return flush()
}
