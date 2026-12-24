package jc

import (
	"bytes"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

// GNU human-readable sizes are rounded by df. jc reports the byte
// equivalent of the displayed value, not the original filesystem count.
func dfBytes(s string) any {
	return scaledDF(s, 1024)
}
func scaledDF(s string, base int64) any {
	s = strings.ToUpper(strings.TrimSuffix(strings.TrimSuffix(s, "i"), "B"))
	if s == "" {
		return nil
	}
	power := strings.IndexByte("KMGTPEZY", s[len(s)-1]) + 1
	if power > 0 {
		s = s[:len(s)-1]
	}
	if len(s) > 64 || strings.Trim(s, "0123456789.+-") != "" {
		return nil
	}
	n, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil
	}
	bytes := new(big.Int).Exp(big.NewInt(base), big.NewInt(int64(power)), nil)
	bytes.Mul(bytes, n.Num())
	return bytes.Quo(bytes, n.Denom())
}

// BSD df uses decimal multipliers for -H and binary multipliers for -h.
// GNU inode output keeps the total and the percentage as original strings.
func specialDF(input []byte, raw bool) ([]any, string, error) {
	header, body, _ := bytes.Cut(input, []byte("\n"))
	layout := strings.Join(strings.Fields(string(header)), " ")
	var keys []string
	var variant string
	switch layout {
	case "Filesystem Size Used Avail Capacity iused ifree %iused Mounted on":
		keys = []string{"size", "used", "avail", "capacity", "iused", "ifree", "%iused"}
		variant = "bsd-human"
	case "Filesystem Inodes IUsed IFree IUse% Mounted on":
		keys = []string{"inodes", "iused", "ifree", "iuse%"}
		variant = "gnu-inodes"
	default:
		return nil, "", nil
	}
	rows := []any{}
	for i, line := range strings.Split(string(body), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < len(keys)+2 {
			return nil, variant, fmt.Errorf("incomplete df line %d", i+2)
		}
		// Automounter names such as "map auto_home" span multiple fields.
		for j := 4; j < len(f)-len(keys)+4; j++ {
			if strings.HasSuffix(f[j], "%") {
				f[j-4] = strings.Join(f[:j-3], " ")
				f = f[j-4:]
				break
			}
		}
		row := map[string]any{"filesystem": f[0], "mounted_on": strings.Join(f[len(keys)+1:], " ")}
		for j, key := range keys {
			s := f[j+1]
			if raw || key == "inodes" || key == "iuse%" {
				row[key] = s
				continue
			}
			if key == "capacity" || key == "%iused" {
				n, err := strconv.Atoi(strings.TrimSuffix(s, "%"))
				k := strings.TrimPrefix(key, "%") + "_percent"
				row[k] = nil
				if err == nil {
					row[k] = n
				}
				continue
			}
			if key == "avail" {
				key = "available"
			}
			base := int64(1024)
			if variant == "bsd-human" && !strings.HasSuffix(s, "i") {
				base = 1000
			}
			row[key] = scaledDF(s, base)
		}
		rows = append(rows, row)
	}
	return rows, variant, nil
}
func adaptDF(data any, variant string, raw bool) {
	rows, _ := data.([]any)
	for _, item := range rows {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if raw {
			rename(row, "capacity_percent", "capacity")
			rename(row, "iused_percent", "%iused")
			if value, ok := row["use_percent"]; ok {
				row["use%"] = value
				delete(row, "use_percent")
			}
			if variant == "gnu-human" {
				row["avail"] = row["available"]
				delete(row, "available")
			}
		} else if variant == "gnu-human" {
			for _, key := range []string{"size", "used", "available"} {
				if s, ok := row[key].(string); ok {
					row[key] = dfBytes(s)
				}
			}
		}
	}
}
