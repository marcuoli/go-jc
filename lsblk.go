package jc

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode"
)

var columnWord = regexp.MustCompile("[^ \t]+")

// Translate display columns to byte offsets once per line. Combining marks
// and Hangul medial/final jamo belong to the preceding character cell.
func displayColumns(line string) []int {
	offsets := make([]int, 0, len(line)+1)
	for i, c := range line {
		switch {
		case unicode.Is(unicode.Mn, c) || unicode.Is(unicode.Me, c) || unicode.Is(unicode.Cf, c) && c != 0xad || c >= 0x1160 && c <= 0x11ff:
			continue
		case c >= 0x1100 && c <= 0x115f || c >= 0x2e80 && c <= 0xa4cf || c >= 0xac00 && c <= 0xd7a3 || c >= 0xff01 && c <= 0xff60 || c >= 0x1f300 && c <= 0x1faff || c >= 0x20000 && c <= 0x3fffd:
			offsets = append(offsets, i)
		}
		offsets = append(offsets, i)
	}
	return append(offsets, len(line))
}
func parseBlocks(ctx context.Context, b []byte, o Options) (any, error) {
	head, rest, _ := strings.Cut(string(b), "\n")
	head = strings.TrimSpace(head)
	spans := columnWord.FindAllStringIndex(head, -1)
	if len(spans) == 0 {
		return nil, errors.New("missing lsblk header")
	}
	keys := strings.Fields(strings.NewReplacer("-", "_", ":", "_").Replace(strings.ToLower(head)))
	if len(keys) != len(spans) {
		return nil, errors.New("ambiguous whitespace in lsblk header")
	}
	rows := []any{}
	for _, line := range strings.Split(rest, "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		offsets := displayColumns(line)
		row := object{}
		for i, k := range keys {
			start, end := offsets[min(spans[i][0], len(offsets)-1)], len(line)
			if i+1 < len(keys) {
				end = offsets[min(spans[i+1][0], len(offsets)-1)]
			}
			if i > 0 {
				for start > 0 && start < len(line) && line[start-1] != ' ' && line[start] != ' ' {
					start--
				}
			}
			for end > start && end < len(line) && line[end-1] != ' ' && line[end] != ' ' {
				end--
			}
			val := strings.TrimSpace(line[start:end])
			if k == "name" {
				val = strings.TrimLeft(val, " ├─└│")
			}
			row[k] = nullable(val)
			if k == "mountpoints" {
				points := []string{}
				if val != "" {
					points = append(points, val)
				}
				row[k] = points
			}
			if o.Raw || val == "" {
				continue
			}
			switch k {
			case "ro", "rm", "rota", "disc_zero", "rand":
				row[k] = val == "1"
			case "ra", "alignment", "min_io", "opt_io", "phy_sec", "log_sec", "rq_size", "disc_aln":
				row[k] = number(val, false)
			case "size", "disc_gran", "disc_max", "wsame":
				row[k+"_bytes"] = dfBytes(val)
			}
		}
		if row["name"] == nil && len(rows) > 0 && row["mountpoints"] != nil {
			prev := rows[len(rows)-1].(object)
			prev["mountpoints"] = append(prev["mountpoints"].([]string), row["mountpoints"].([]string)...)
			continue
		}
		rows = append(rows, row)
	}
	return rows, nil
}
