package jc

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

type descriptor struct {
	text   string
	raw    bool
	strict bool
}

func (d *descriptor) skip() {
	for {
		d.text = strings.TrimLeft(d.text, " \t\r\n")
		if !strings.HasPrefix(d.text, "#") {
			return
		}
		_, d.text, _ = strings.Cut(d.text, "\n")
	}
}
func (d *descriptor) take(c byte) bool {
	d.skip()
	if len(d.text) == 0 || d.text[0] != c {
		return false
	}
	d.text = d.text[1:]
	return true
}
func (d *descriptor) value(stops string) string {
	d.skip()
	var quote byte
	start := d.text
	for i := 0; i < len(start); i++ {
		c := start[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if strings.IndexByte(stops, c) >= 0 {
			d.text = start[i:]
			return strings.Trim(strings.TrimSpace(start[:i]), "\"'")
		}
	}
	d.text = ""
	return strings.Trim(strings.TrimSpace(start), "\"'")
}

var numericTNS = map[string]string{"port": "port_int", "sdu": "sdu_bytes", "send_buf_size": "send_buf_size_bytes", "recv_buf_size": "recv_buf_size_bytes", "queuesize": "queuesize_int", "retries": "retries_int", "retry_count": "retry_count_int", "delay": "delay_seconds", "server_wait_timeout": "server_wait_timeout_seconds", "connect_timeout": "connect_timeout_ms", "transport_connect_timeout": "transport_connect_timeout_ms"}

func tnsNumber(key, s string) any {
	scale := int64(1)
	if strings.HasSuffix(key, "_ms") {
		s = strings.ToLower(s)
		if !strings.HasSuffix(s, "ms") {
			scale = 1000
		}
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(s, "ms"), "s"))
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > math.MaxInt64/scale {
		return nil
	}
	return n * scale
}
func (d *descriptor) groups(parent string, depth int, insideAddress bool) (map[string]any, error) {
	if depth > 128 {
		return nil, errors.New("descriptor nesting exceeds 128")
	}
	node := map[string]any{}
	hops := []any{}
	for d.take('(') {
		key := strings.ToLower(d.value("=()#"))
		if key == "" || !d.take('=') {
			return nil, errors.New("expected descriptor key and equals sign")
		}
		d.skip()
		var v any
		if strings.HasPrefix(d.text, "(") {
			// Hops repeat addresses in JSON. An address containing another
			// address would multiply that subtree at every source route.
			if insideAddress && key == "address" {
				return nil, errors.New("nested address in net service descriptor")
			}
			obj, err := d.groups(key, depth+1, insideAddress || key == "address")
			if err != nil {
				return nil, err
			}
			v = obj
			if key == "address" {
				hops = append(hops, obj)
			}
			if key == "address_list" {
				if a, ok := obj["_ordered_addresses"].([]any); ok {
					delete(obj, "_ordered_addresses")
					hops = append(hops, a...)
				}
			}
		} else {
			s := d.value(")#")
			v = s
			if field := numericTNS[key]; !d.raw && field != "" {
				node[field] = tnsNumber(field, s)
			}
		}
		if !d.take(')') && (d.strict || d.text != "" || obj(v) == nil) {
			return nil, fmt.Errorf("unclosed descriptor %s", key)
		}
		old, exists := node[key]
		switch {
		case exists:
			list, ok := old.([]any)
			if !ok {
				list = []any{old}
			}
			node[key] = append(list, v)
		case key == "address" || key == "address_list" || key == "description" && parent == "description_list":
			node[key] = []any{v}
		default:
			node[key] = v
		}
	}
	if parent == "address_list" {
		node["_ordered_addresses"] = hops
	}
	if _, ok := node["source_route"]; ok && len(hops) > 0 {
		node["hops"] = hops
	}
	return node, nil
}
func parseTNS(ctx context.Context, b []byte, o Options) (any, error) {
	d := descriptor{text: string(b), raw: o.Raw, strict: o.Strict}
	rows := []any{}
	for {
		d.skip()
		if d.text == "" {
			return rows, nil
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		names := d.value("=()#")
		if names == "" || !d.take('=') {
			return nil, errors.New("expected net service name")
		}
		// An archive may contain absolute paths belonging to another host.
		// Record IFILE as data without following it on the collector.
		if strings.EqualFold(names, "IFILE") {
			rows = append(rows, map[string]any{"name": nil, "aliases": []string{}, "ifile": d.value("\r\n#")})
			continue
		}
		aliases := strings.Split(names, ",")
		for i, s := range aliases {
			aliases[i] = strings.TrimSpace(s)
		}
		row, err := d.groups("", 0, false)
		if err != nil {
			return nil, err
		}
		if len(row) == 0 {
			if !o.Strict && d.text != "" {
				d.value("\r\n")
				continue
			}
			return nil, errors.New("missing descriptor")
		}
		row["name"] = aliases[0]
		row["aliases"] = aliases
		rows = append(rows, row)
	}
}
