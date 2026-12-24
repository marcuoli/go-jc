package jc

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

func tags(s string) []string {
	if s == "" {
		return []string{}
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}
func ansible(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var book, play map[string]any
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if strings.HasPrefix(s, "playbook:") {
			book = map[string]any{"playbook": strings.TrimSpace(s[9:]), "plays": []any{}}
			rows = append(rows, book)
		} else if m := playLine.FindStringSubmatch(s); m != nil {
			if book == nil {
				book = map[string]any{"playbook": nil, "plays": []any{}}
				rows = append(rows, book)
			}
			play = map[string]any{"number": number(m[1], o.Raw), "hosts": tags(m[2]), "name": strings.TrimSpace(m[3]), "tags": tags(m[4])}
			book["plays"] = append(book["plays"].([]any), play)
		} else if strings.HasPrefix(s, "TASK TAGS:") && play != nil {
			play["task_tags"] = tags(strings.Trim(s[10:], " []"))
		}
	}
	return rows, nil
}
func apache(ctx context.Context, b []byte, o Options) (any, error) {
	hosts := []any{}
	defines := []string{}
	result := map[string]any{"mutexes": []any{}}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if m := hostLine.FindStringSubmatch(s); m != nil {
			h := map[string]any{"address": m[1], "port": m[2], "name": m[3], "default": false, "aliases": []string{}, "wild_aliases": []string{}, "path": m[4], "line": number(m[5], o.Raw)}
			if !o.Raw {
				h["port_num"] = number(m[2], false)
			}
			hosts = append(hosts, h)
			continue
		}
		k, v, _ := strings.Cut(s, ": ")
		v = strings.Trim(v, "\"")
		switch k {
		case "ServerRoot":
			result["server_root"] = v
		case "Main DocumentRoot":
			result["main_document_root"] = v
		case "Define":
			defines = append(defines, v)
		}
	}
	result["virtual_hosts"] = hosts
	result["defines"] = defines
	return result, nil
}

var promLine = regexp.MustCompile("^([^ {]+)(?:\\{(.*)\\})? +([^ ]+)(?: +([^ ]+))?$")
var labelPair = regexp.MustCompile("([a-zA-Z_][a-zA-Z0-9_]*)=(\"(?:[^\"\\\\]|\\\\.)*\")")

func metrics(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	info := map[string]map[string]any{}
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "#") {
			f := strings.SplitN(s, " ", 4)
			if len(f) == 4 {
				if info[f[2]] == nil {
					info[f[2]] = map[string]any{}
				}
				info[f[2]][strings.ToLower(f[1])] = f[3]
			}
			continue
		}
		m := promLine.FindStringSubmatch(s)
		if m == nil {
			return nil, errors.New("unexpected metric format")
		}
		attrs := info[m[1]]
		labels := map[string]string{}
		for _, pair := range labelPair.FindAllStringSubmatch(m[2], -1) {
			v, err := strconv.Unquote(pair[2])
			if err != nil {
				return nil, err
			}
			labels[pair[1]] = v
		}
		row := map[string]any{"name": m[1], "labels": labels, "value": m[3], "timestamp": nullable(m[4]), "help": attrs["help"], "unit": attrs["unit"], "type": attrs["type"], "exemplar": nil}
		if !o.Raw {
			row["value_float"] = rate(m[3], false)
			row["timestamp_float"] = rate(m[4], false)
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func bigtable(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row map[string]any
	keyNext := false
	var family, column, date string
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		switch {
		case s == "":
			continue
		case strings.HasPrefix(s, "----"):
			keyNext = true
		case keyNext:
			row = map[string]any{"key": s, "cells": map[string]map[string]string{}}
			if o.Raw {
				row["cells"] = []any{}
			}
			rows = append(rows, row)
			keyNext = false
		case strings.HasPrefix(s, "\"") && row != nil:
			value, err := strconv.Unquote(s)
			if err != nil {
				return nil, err
			}
			if o.Raw {
				ts, err := time.ParseInLocation("2006/01/02-15:04:05", date, o.Location)
				if err != nil {
					return nil, err
				}
				cell := map[string]any{"column_family": family, "column": column, "value": value, "timestamp_iso": ts.Format("2006-01-02T15:04:05"), "timestamp_epoch": ts.Unix(), "timestamp_epoch_utc": nil}
				row["cells"] = append(row["cells"].([]any), cell)
			} else {
				cells := row["cells"].(map[string]map[string]string)
				if cells[family] == nil {
					cells[family] = map[string]string{}
				}
				if _, seen := cells[family][column]; !seen {
					cells[family][column] = value
				}
			}
		default:
			key, stamp, ok := strings.Cut(s, "@")
			if !ok {
				if row != nil {
					row["key"] = row["key"].(string) + "\n" + s
					continue
				}
				return nil, errors.New("missing Bigtable timestamp")
			}
			family, column, _ = strings.Cut(strings.TrimSpace(key), ":")
			date = strings.TrimSpace(stamp)
		}
	}
	return rows, nil
}

func rateFields(values []string, raw bool) map[string]any {
	r := map[string]any{}
	for i, k := range []string{"last_2s", "last_10s", "last_40s", "cumulative"} {
		if i >= len(values) {
			break
		}
		v := values[i]
		if raw {
			r[k] = v
			continue
		}
		magnitude := strings.TrimRight(v, "KMGTbB")
		n, _ := strconv.ParseFloat(magnitude, 64)
		for _, ch := range strings.TrimPrefix(v, magnitude) {
			if scale := strings.IndexRune("KMGT", ch); scale >= 0 {
				for j := 0; j <= scale; j++ {
					n *= 1000
				}
			}
		}
		r[k] = int64(n)
	}
	return r
}
func bandwidth(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	clients := []any{}
	result := map[string]any{}
	var client map[string]any
	metadata := object{}
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if k, v, ok := strings.Cut(s, ": "); ok {
			if name := map[string]string{"interface": "device", "IP address is": "ip_address", "MAC address is": "mac_address"}[k]; name != "" {
				metadata[name] = strings.TrimSpace(v)
				continue
			}
		}
		f := strings.Fields(s)
		if len(f) < 4 {
			continue
		}
		if len(f) >= 6 && (f[len(f)-5] == "=>" || f[len(f)-5] == "<=") {
			pos := len(f) - 5
			conn := rateFields(f[pos+1:], o.Raw)
			host := f[pos-1]
			if _, err := netip.ParseAddr(host); err != nil && strings.Contains(host, ":") {
				i := strings.LastIndexByte(host, ':')
				host, conn["host_port"] = strings.Trim(host[:i], "[]"), host[i+1:]
			}
			conn["host_name"] = host
			if f[pos] == "=>" {
				conn["direction"] = "send"
				client = map[string]any{"index": number(f[0], false), "connections": []any{conn}}

			} else if client != nil {
				conn["direction"] = "receive"
				client["connections"] = append(client["connections"].([]any), conn)
				clients = append(clients, client)
				client = nil
			}
			continue
		}
		key, _, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		key, _, _ = strings.Cut(key, " (")
		key = fieldKey(key)
		if key == "cumulative" {
			key = "cumulative_rate"
		}
		result[key] = rateFields(f[len(f)-3:], o.Raw)
		if key == "cumulative_rate" {
			for k, v := range metadata {
				result[k] = v
			}
			result["clients"] = clients
			client = nil
			rows = append(rows, result)
			clients = []any{}
			result = map[string]any{}
		}
	}
	return rows, nil
}
