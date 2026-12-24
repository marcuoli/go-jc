package jc

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var headerList = regexp.MustCompile("^(accept|accept-encoding|accept-language|connection|server|cache-control|accept-ranges|via|set-cookie|x-cache-hits|alt-svc|content-security-policy(-report-only)?|transfer-encoding|pragma|content-language|content-encoding|link|cookie|www-authenticate|if-none-match|forwarded|x-forwarded-for|te|vary|allow|upgrade|if-match|permissions-policy(-report-only)?|expect-ct|reporting-endpoints)$")
var responseLine = regexp.MustCompile("^HTTP/[0-9.]+ [0-9]{3}( |$)")

func headerValues(k, s string) []string {
	if k == "set-cookie" {
		return []string{s}
	}
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			if k == "link" {
				if j := strings.IndexByte(s[i:], '>'); j >= 0 {
					i += j
				}
			}
		case '"':
			// Entity tags use opaque quoted bytes, not HTTP quoted-pair escaping.
			for j := i + 1; j < len(s); j++ {
				if s[j] == '\\' && k != "if-none-match" && k != "if-match" {
					j++
					continue
				}
				if s[j] == '"' {
					i = j
					break
				}
			}
		case ',':
			out = append(out, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	return append(out, strings.TrimSpace(s[start:]))
}

func httpHeaders(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	var row object
	var key string
	var value strings.Builder
	flush := func() {
		if key == "" {
			return
		}
		k, v := key, value.String()
		key = ""
		value.Reset()
		if strings.HasPrefix(k, "_") || strings.HasSuffix(k, "_epoch_utc") || strings.HasSuffix(k, "_seconds") {
			return
		}
		if k == "x-cache-hits" && !o.Raw {
			for _, v := range headerValues(k, v) {
				row[k] = append(entries(row[k]), number(v, false))
			}
			return
		}
		if headerList.MatchString(k) {
			prev, _ := row[k].([]string)
			row[k] = append(prev, headerValues(k, v)...)
			return
		}
		if _, exists := row[k]; exists && (k == "location" || k == "content-disposition") {
			return
		}
		row[k] = v
		if o.Raw {
			return
		}
		switch k {
		case "content-length", "age":
			row[k] = number(v, false)
		case "date", "last-modified", "expires", "retry-after", "if-modified-since":
			if k == "retry-after" {
				if n, e := strconv.Atoi(v); e == nil {
					row[k+"_seconds"] = n
					return
				}
			}
			if ts, e := time.Parse(time.RFC1123, v); e == nil {
				row[k+"_epoch_utc"] = ts.Unix()
			}
		}
	}
	verbose := strings.Contains(string(b), "\n< HTTP/")
	wget := strings.HasPrefix(string(b), "  HTTP/")
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line = strings.TrimSuffix(line, "\r")
		if verbose {
			if !strings.HasPrefix(line, "< ") && !strings.HasPrefix(line, "> ") {
				continue
			}
			line = line[2:]
		}
		if wget {
			line = strings.TrimPrefix(line, "  ")
		}
		if strings.TrimSpace(line) == "" {
			flush()
			row = nil
			continue
		}
		if key != "" && (line[0] == ' ' || line[0] == '\t') {
			value.WriteByte(' ')
			value.WriteString(strings.TrimSpace(line))
			continue
		}
		flush()
		if row == nil || wget && responseLine.MatchString(line) {
			row = object{}
			rows = append(rows, row)
			f := strings.SplitN(line, " ", 3)
			if responseLine.MatchString(line) {
				row["_type"] = "response"
				row["_response_version"] = f[0]
				row["_response_status"] = number(f[1], false)
				row["_response_reason"] = nil
				if len(f) == 3 {
					row["_response_reason"] = nullable(f[2])
				}
				continue
			}
			if len(f) == 3 && strings.HasPrefix(f[2], "HTTP/") {
				row["_type"] = "request"
				row["_request_method"] = f[0]
				row["_request_uri"] = f[1]
				row["_request_version"] = f[2]
				continue
			}
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.Map(func(c rune) rune {
			if c >= 'A' && c <= 'Z' {
				return c + 32
			}
			return c
		}, strings.TrimSpace(k))
		value.WriteString(strings.TrimSpace(v))
	}
	flush()
	return rows, nil
}
