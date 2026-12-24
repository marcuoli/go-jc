package jc

import "strings"

// RFC 5424 parameters may contain escaped delimiters. Parse the structured
// prefix before looking for a message, which can contain arbitrary brackets.
func structuredLog(s string) (any, string, bool) {
	if s == "-" || strings.HasPrefix(s, "- ") {
		return nil, strings.TrimPrefix(s[1:], " "), true
	}
	var data []any
	for strings.HasPrefix(s, "[") {
		s = s[1:]
		j := strings.IndexAny(s, " ]")
		if j < 1 {
			return nil, "", false
		}
		params := object{}
		item := object{"identity": s[:j], "parameters": params}
		s = s[j:]
		for strings.HasPrefix(s, " ") {
			s = strings.TrimLeft(s, " ")
			key, tail, ok := strings.Cut(s, "=\"")
			if !ok {
				return nil, "", false
			}
			if i := strings.LastIndexByte(key, ' '); i >= 0 {
				key = key[i+1:]
			}
			var value strings.Builder
			i := 0
			for i < len(tail) && tail[i] != '"' {
				if tail[i] == '\\' && i+1 < len(tail) && strings.ContainsRune("\\\"]", rune(tail[i+1])) {
					i++
				}
				value.WriteByte(tail[i])
				i++
			}
			if i == len(tail) {
				return nil, "", false
			}
			params[key] = value.String()
			s = tail[i+1:]
		}
		if !strings.HasPrefix(s, "]") {
			return nil, "", false
		}
		s = s[1:]
		data = append(data, item)
	}
	return data, strings.TrimPrefix(s, " "), len(data) > 0
}
