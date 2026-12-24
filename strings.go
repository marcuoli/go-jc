package jc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"strings"
	"time"
)

func isoDate(_ context.Context, b []byte, _ Options) (any, error) {
	text := strings.TrimSpace(string(b))
	for _, layout := range []string{time.RFC3339Nano, time.DateOnly, time.DateTime, "2006-01-02T15:04:05", "2006-01-02T15:04:05-0700"} {
		t, err := time.Parse(layout, text)
		if err != nil {
			continue
		}
		r := calendar(t, true)
		r["microsecond"] = t.Nanosecond() / 1000
		r["timestamp"] = t.Unix()
		if t.Nanosecond() != 0 {
			r["iso"] = t.Format("2006-01-02T15:04:05.000000-07:00")
		}
		return r, nil
	}
	return nil, errors.New("invalid ISO date")
}

// Decode captured JWT fields only. The result conveys no authentication or trust.
func parseJWT(_ context.Context, b []byte, _ Options) (any, error) {
	parts := strings.Split(strings.TrimSpace(string(b)), ".")
	if len(parts) != 3 {
		return nil, errors.New("expected three token segments")
	}
	r := map[string]any{"signature": parts[2]}
	for j, key := range []string{"header", "payload"} {
		data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[j], "="))
		if err != nil {
			return nil, err
		}
		if !json.Valid(data) {
			return nil, errors.New("invalid token JSON")
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.UseNumber()
		var v any
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		r[key] = v
	}
	return r, nil
}
func parseURL(_ context.Context, b []byte, _ Options) (any, error) {
	s := strings.TrimSpace(string(b))
	u, err := url.Parse(s)
	if err != nil {
		return nil, err
	}
	netloc := u.Host
	if u.User != nil {
		netloc = u.User.String() + "@" + netloc
	}
	row := map[string]any{"url": s, "scheme": nullable(u.Scheme), "netloc": nullable(netloc), "path": nil, "parent": nil, "filename": nil, "stem": nil, "extension": nil, "path_list": nil, "query": nullable(u.RawQuery), "fragment": nullable(u.EscapedFragment()), "username": nil, "password": nil, "hostname": nullable(u.Hostname()), "port": nil}
	if u.User != nil {
		row["username"] = u.User.Username()
		if p, ok := u.User.Password(); ok {
			row["password"] = p
		}
	}
	if u.Port() != "" {
		row["port"] = number(u.Port(), false)
	}
	if p := u.EscapedPath(); p != "" {
		if u.Host == "" && strings.HasPrefix(p, "//") {
			p = "/" + strings.TrimLeft(p, "/")
		}
		maps.Copy(row, pathData(p).(map[string]any))
		row["path_list"] = strings.FieldsFunc(p, func(c rune) bool { return c == '/' })
		if row["extension"] == "" {
			row["extension"] = nil
		}
	}
	encoded := maps.Clone(row)
	decoded := maps.Clone(row)
	for k, v := range decoded {
		if text, ok := v.(string); ok {
			if value, e := url.PathUnescape(text); e == nil {
				decoded[k] = value
			}
		}
	}
	row["encoded"] = encoded
	row["decoded"] = decoded
	row["query_obj"] = nil
	if u.RawQuery != "" {
		row["query_obj"] = u.Query()
	}
	return row, nil
}
