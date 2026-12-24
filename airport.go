package jc

import (
	"context"
	"regexp"
	"strings"
)

// Older macOS captures use -s for a scan, not for streaming.
var airportNetwork = regexp.MustCompile("^(.*?) +([0-9a-fA-F:]{17}) +(-?[0-9]+) +(\\S+) +([YN]) +(\\S+) +(.*)$")

func airportScan(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		m := airportNetwork.FindStringSubmatch(s)
		if m == nil {
			continue
		}
		row := object{"ssid": strings.TrimSpace(m[1]), "bssid": m[2], "rssi": number(m[3], o.Raw), "channel": m[4], "ht": m[5], "cc": m[6], "security": strings.TrimSpace(m[7])}
		if !o.Raw {
			row["ht"] = m[5] == "Y"
			row["security"] = strings.Fields(m[7])
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func airportInfo(ctx context.Context, b []byte, o Options) (any, error) {
	row := object{}
	for _, s := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		k, v, ok := strings.Cut(s, ":")
		if !ok {
			continue
		}
		k = fieldKey(strings.ReplaceAll(k, ".", "_"))
		v = strings.TrimSpace(v)
		row[k] = v
		switch k {
		case "agrctlrssi", "agrextrssi", "agrctlnoise", "agrextnoise", "lasttxrate", "maxrate", "lastassocstatus", "mcs":
			row[k] = number(v, o.Raw)
		}
	}
	return row, nil
}
