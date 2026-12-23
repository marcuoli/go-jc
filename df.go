package jc

import (
	"math/big"
	"strings"
)

// GNU human-readable sizes are rounded by df. jc reports the byte
// equivalent of the displayed value, not the original filesystem count.
func dfBytes(s string) any {
	if s == "" {
		return nil
	}
	power := strings.IndexByte("KMGTPEZY", s[len(s)-1]) + 1
	if power > 0 {
		s = s[:len(s)-1]
	}
	n, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil
	}
	bytes := new(big.Int).Lsh(big.NewInt(1), uint(10*power))
	bytes.Mul(bytes, n.Num())
	return bytes.Quo(bytes, n.Denom())
}
func adaptDF(data any, variant string, raw bool) {
	rows, _ := data.([]any)
	for _, item := range rows {
		row, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if raw {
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
