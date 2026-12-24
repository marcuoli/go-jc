package jc

import (
	"context"
	"strconv"
	"strings"
)

// Read quoted shell words without performing substitutions or executing input.
func shellLiteral(s string, raw bool) (string, string) {
	var out strings.Builder
	var quote byte
	ansi := false
	for len(s) > 0 {
		c := s[0]
		if quote == 0 && (c == ' ' || c == '\n' || c == '\t' || c == ')') {
			break
		}
		s = s[1:]
		if quote == 0 && c == '$' && strings.HasPrefix(s, "'") {
			ansi = true
			quote = '\''
			s = s[1:]
			continue
		}
		if c == quote && quote != 0 {
			quote = 0
			ansi = false
			continue
		}
		if quote == 0 && (c == '\'' || c == '"') {
			quote = c
			continue
		}
		if c == '\\' && len(s) > 0 {
			if ansi && raw {
				out.WriteByte(c)
				out.WriteByte(s[0])
				s = s[1:]
				continue
			}
			if ansi {
				if r, _, tail, err := strconv.UnquoteChar("\\"+s, '\''); err == nil {
					out.WriteRune(r)
					s = tail
					continue
				}
			}
			if quote == 0 || quote == '"' && strings.ContainsRune("\\\"$\x60", rune(s[0])) {
				c = s[0]
				s = s[1:]
			}
		}
		out.WriteByte(c)
	}
	return out.String(), s
}

func declarations(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	for s := string(b); len(s) > 0; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line, rest, _ := strings.Cut(s, "\n")
		if strings.HasSuffix(strings.TrimSpace(line), " ()") {
			break
		}
		flags := ""
		if strings.HasPrefix(s, "export ") {
			flags = "-x"
			s = s[7:]
		}
		if strings.HasPrefix(s, "declare ") || strings.HasPrefix(s, "typeset ") {
			_, s, _ = strings.Cut(s, " ")
			flags = "-"
			for strings.HasPrefix(s, "-") {
				var flag string
				flag, s, _ = strings.Cut(s, " ")
				flags += flag
			}
		}
		name, value, ok := strings.Cut(s, "=")
		if !ok || strings.Contains(name, "\n") {
			name, _, _ = strings.Cut(s, "\n")
			ok = false
		}
		if strings.TrimSpace(name) == "" {
			s = rest
			continue
		}
		row := object{"name": name, "type": "variable", "value": nil}
		for k, flag := range map[string]string{"readonly": "r", "integer": "i", "lowercase": "l", "uppercase": "u", "exported": "x"} {
			row[k] = nil
			if flags != "" {
				row[k] = strings.Contains(flags, flag)
			}
		}
		convert := func(t string) any {
			if row["integer"] == true {
				return number(t, o.Raw)
			}
			return t
		}
		if !ok {
			if strings.Contains(flags, "a") {
				row["type"] = "array"
			}
			if strings.Contains(flags, "A") {
				row["type"] = "associative"
			}
			s = rest
		} else if strings.HasPrefix(value, "(") {
			assoc := strings.Contains(flags, "A")
			row["type"] = "array"
			if assoc {
				row["type"] = "associative"
			}
			arr := []any{}
			dict := object{}
			s = strings.TrimLeft(value[1:], " ")
			for strings.HasPrefix(s, "[") {
				k, word, found := strings.Cut(s[1:], "]=")
				if !found {
					break
				}
				k = strings.Trim(k, "'\"")
				if flags == "" && raidNumber(k, false) == nil {
					assoc = true
					row["type"] = "associative"
				}
				v, tail := shellLiteral(word, o.Raw)
				if assoc {
					dict[k] = convert(v)
				} else {
					arr = append(arr, convert(v))
				}
				s = strings.TrimLeft(tail, " \t")
			}
			for !assoc && s != "" && !strings.HasPrefix(s, ")") {
				v, tail := shellLiteral(s, o.Raw)
				if tail == s {
					break
				}
				arr = append(arr, convert(v))
				s = strings.TrimLeft(tail, " \t")
			}
			row["value"] = arr
			if len(dict) > 0 {
				row["value"] = dict
			}
			_, s, _ = strings.Cut(s, "\n")
		} else {
			v, tail := shellLiteral(value, o.Raw)
			row["value"] = convert(v)
			_, s, _ = strings.Cut(tail, "\n")
		}
		rows = append(rows, row)
	}
	return rows, nil
}
