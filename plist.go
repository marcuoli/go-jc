package jc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"time"

	"howett.net/plist"
)

// Check the offset table before decoding. Repeated offsets can otherwise
// cause a small input to allocate many copies of the same payload.
func checkPlist(data []byte) error {
	if !bytes.HasPrefix(data, []byte("bplist00")) {
		return nil
	}
	invalid := errors.New("invalid binary plist object table")
	if len(data) < 40 {
		return invalid
	}
	trailer := data[len(data)-32:]
	width, ref := uint64(trailer[6]), uint64(trailer[7])
	count, start := binary.BigEndian.Uint64(trailer[8:]), binary.BigEndian.Uint64(trailer[24:])
	limit := uint64(len(data) - 32)
	if width == 0 || width > 8 || ref == 0 || ref > 8 || start > limit || count > (limit-start)/width {
		return invalid
	}
	read := func(buf []byte) uint64 {
		var n uint64
		for _, v := range buf {
			n = n<<8 | uint64(v)
		}
		return n
	}
	budget := uint64(len(data))
	for i := range count {
		pos := start + i*width
		off := read(data[pos : pos+width])
		if off >= start {
			return invalid
		}
		tag := data[off]
		n, unit := uint64(tag&15), uint64(1)
		switch tag >> 4 {
		case 1:
			n = 1 << n
		case 4, 5, 6, 10, 13:
			switch tag >> 4 {
			case 6:
				unit = 2
			case 10:
				unit = ref
			case 13:
				unit = 2 * ref
			}
			if n == 15 {
				if off+2 > start {
					return invalid
				}
				size := uint64(1) << (data[off+1] & 3)
				if off+2+size > start {
					return invalid
				}
				n = read(data[off+2 : off+2+size])
			}
		default:
			continue
		}
		if n > budget/unit || n > (start-off)/unit {
			return invalid
		}
		budget -= n * unit
	}
	return nil
}

func plistData(value any, loc *time.Location) any {
	switch v := value.(type) {
	case time.Time:
		return documentISO(v.UTC().Round(time.Microsecond), false)
	case []byte:
		return hexOctets(v)
	case plist.UID:
		return object{"CF$UID": uint64(v)}
	case []any:
		for i, item := range v {
			v[i] = plistData(item, loc)
		}
	case map[string]any:
		for key, item := range v {
			if ts, ok := item.(time.Time); ok {
				// plistlib returns naive UTC wall-clock fields. jc interprets those
				// fields in the capture location when producing its epoch companion.
				ts = ts.UTC().Round(time.Microsecond)
				wall := time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), ts.Nanosecond(), loc)
				documentTimestamp(v, key, wall, documentISO(ts, false))
			} else {
				v[key] = plistData(item, loc)
			}
		}
	}
	return value
}
