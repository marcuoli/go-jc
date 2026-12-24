package jc

import (
	"context"
	"regexp"
	"strings"
)

var columnStart = regexp.MustCompile("[^ \\t]+")

func asciiRows(ctx context.Context, input string, multi, raw bool) (any, error) {
	rows := []any{}
	var keys []string
	var spans [][]int
	var group [][]string
	widest, headerWidth := 0, 0
	flush := func() {
		if len(group) == 0 {
			return
		}
		defer func() { group = nil }()
		if keys == nil {
			keys = make([]string, len(group[0]))
			for i := range keys {
				for _, cells := range group {
					if i < len(cells) && cells[i] != "" {
						keys[i] += " " + cells[i]
					}
				}
				keys[i] = strings.ReplaceAll(strings.TrimSpace(keys[i]), " ", "_")
				if !raw {
					keys[i] = strings.ToLower(keys[i])
				}
			}
			return
		}
		r := object{}
		for i, key := range keys {
			var parts []string
			for _, cells := range group {
				if i < len(cells) && cells[i] != "" {
					parts = append(parts, cells[i])
				}
			}
			r[key] = nullable(strings.Join(parts, "\n"))
		}
		rows = append(rows, r)
	}
	for _, line := range strings.Split(input, "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		s := strings.TrimSpace(line)
		if s == "" || strings.Trim(s, "=+- ┏━┳┓┡╇┩└─┴┘┌┐┬├┤┼") == "" {
			flush()
			continue
		}
		var cells []string
		if strings.HasPrefix(s, "|") || strings.HasPrefix(s, "┃") || strings.HasPrefix(s, "│") {
			s = strings.NewReplacer("┃", "|", "│", "|").Replace(s)
			cells = strings.Split(strings.TrimSuffix(s[1:], "|"), "|")
			for i := range cells {
				cells[i] = strings.TrimSpace(cells[i])
			}
			if headerWidth == 0 {
				headerWidth = len(s)
			}
			if len(s) > widest {
				widest = len(s)
			}
		} else {
			if spans == nil {
				spans = columnStart.FindAllStringIndex(line, -1)
			}
			for i, span := range spans {
				end := len(line)
				if i+1 < len(spans) {
					end = min(end, spans[i+1][0])
				}
				cells = append(cells, strings.TrimSpace(line[min(span[0], end):end]))
			}
		}
		group = append(group, cells)
		if !multi {
			flush()
		}
	}
	flush()
	// An overlong continuation leaves the header's right border as a delimiter.
	if multi && widest > headerWidth {
		for _, r := range rows {
			obj(r)[""] = nil
		}
	}
	return rows, nil
}
