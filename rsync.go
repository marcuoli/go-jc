package jc

import (
	"bufio"
	"context"
	"io"
	"regexp"
	"strings"
	"time"
)

var syncLog = regexp.MustCompile("^([0-9/]{10}) ([0-9:]{8}) \\[([0-9]+)\\] (.*)$")
var syncItem = regexp.MustCompile("^([<>ch.][fdLDS][.a-zA-Z+? ]{7}(?:[.a-zA-Z+? ]{2})?|\\*deleting) +(.+)$")
var syncSent = regexp.MustCompile("^sent ([0-9,.A-Z]+) bytes +received ([0-9,.A-Z]+) bytes +(?:(\\S+) bytes/sec|total size (\\S+))$")
var syncTotal = regexp.MustCompile("^total size is (\\S+) +speedup is ([0-9,.]+)")
var syncStats = regexp.MustCompile("^(Number of files|Number of created files|Number of deleted files|Number of regular files transferred|Total file size|Total transferred file size|Literal data|Matched data|File list size|File list generation time|File list transfer time): ([0-9,.A-Z]+)")
var syncCounts = regexp.MustCompile("(reg|dir|link): ([0-9,]+)")

func syncFile(m []string) object {
	meta := m[1]
	r := object{"type": "file", "filename": m[2], "metadata": meta, "update_type": map[byte]string{'<': "file sent", '>': "file received", 'c': "local change or creation", '.': "not updated", '*': "message", 'h': "hard link"}[meta[0]], "file_type": map[byte]any{'f': "file", 'd': "directory", 'L': "symlink", 'D': "device", 'S': "special file"}[meta[1]]}
	if meta == "*deleting" {
		r["file_type"] = nil
	}
	for i, k := range []string{"checksum_or_value", "size", "modification_time", "permissions", "owner", "group", "", "acl", "extended_attribute"} {
		if k == "" || i+2 >= len(meta) && meta != "*deleting" {
			continue
		}
		var v any
		if meta != "*deleting" {
			switch meta[i+2] {
			case '+', ' ', '?':
			case '.':
				v = false
			default:
				v = true
			}
		}
		r[k+"_different"] = v
	}
	return r
}

func streamRsync(ctx context.Context, r io.Reader, o Options, emit func(Record) error) error {
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 4<<20)
	summary := object{}
	value := func(s string, float bool) any {
		if o.Raw {
			return s
		}
		s = strings.ReplaceAll(s, ",", "")
		if float && strings.Trim(s, "0123456789.") == "" {
			return rate(s, false)
		}
		n := scaledDF(s, 1000)
		if float && n != nil {
			return rate(asText(n), false)
		}
		return n
	}
	flush := func() error {
		if len(summary) == 0 {
			return nil
		}
		summary["type"] = "summary"
		err := emit(Record{Data: summary})
		summary = object{}
		return err
	}
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		s := strings.TrimLeft(scanner.Text(), " \t")
		log := syncLog.FindStringSubmatch(s)
		if log != nil {
			s = log[4]
		}
		stamp := func(row object) {
			if log == nil {
				return
			}
			row["date"] = log[1]
			row["time"] = log[2]
			row["process"] = number(log[3], o.Raw)
			if !o.Raw && (!o.buffered || row["type"] == "file") {
				if ts, e := time.ParseInLocation("2006/01/02 15:04:05", log[1]+" "+log[2], o.Location); e == nil {
					row["epoch"] = ts.Unix()
				}
			}
		}
		if m := syncItem.FindStringSubmatch(s); m != nil {
			file := syncFile(m)
			stamp(file)
			if err := emit(Record{Data: file}); err != nil {
				return err
			}
			continue
		}
		if m := syncSent.FindStringSubmatch(s); m != nil {
			summary["sent"] = value(m[1], false)
			summary["received"] = value(m[2], false)
			if m[4] != "" {
				stamp(summary)
				summary["total_size"] = value(m[4], false)
				if err := flush(); err != nil {
					return err
				}
			} else {
				summary["bytes_sec"] = value(m[3], true)
			}
			continue
		}
		if m := syncTotal.FindStringSubmatch(s); m != nil {
			summary["total_size"] = value(m[1], false)
			summary["speedup"] = value(m[2], true)
			if err := flush(); err != nil {
				return err
			}
			continue
		}
		if log != nil && strings.HasPrefix(s, "total: matches=") {
			stamp(summary)
			for _, f := range strings.Fields(s)[1:] {
				if k, v, ok := strings.Cut(f, "="); ok {
					switch k {
					case "matches", "hash_hits", "false_alarms", "data":
						summary[k] = value(v, false)
					}
				}
			}
		}
		if m := syncStats.FindStringSubmatch(s); m != nil {
			key := map[string]string{"Number of files": "total_files", "Number of created files": "total_created_files", "Number of deleted files": "deleted_files", "Number of regular files transferred": "transferred_files", "Total file size": "transferred_file_size", "Total transferred file size": "transferred_file_size"}[m[1]]
			if key == "" {
				key = fieldKey(m[1])
			}
			// jc retains the first file-size statistic under this key.
			if _, exists := summary[key]; exists {
				continue
			}
			summary[key] = value(m[2], strings.HasSuffix(key, "_time"))
			for _, c := range syncCounts.FindAllStringSubmatch(s, -1) {
				k := c[1]
				if k == "reg" {
					k = "regular"
				}
				if key == "total_created_files" {
					k = "created_" + k
				}
				summary[k+"_files"] = value(strings.TrimSuffix(c[2], ","), false)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return flush()
}
