package jc

import (
	"context"

	"strconv"
	"strings"
	"time"
)

var calendarText = strings.NewReplacer("\\n", "\n", "\\N", "\n", "\\,", ",", "\\;", ";", "\\\\", "\\")

// Separators in quoted parameters and escaped text are literal.
func calendarParts(s string, sep byte, once bool) []string {
	var out []string
	quoted, escaped := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		switch {
		case escaped:
			escaped = false
		case s[i] == '\\':
			escaped = true
		case s[i] == '"':
			quoted = !quoted
		case s[i] == sep && !quoted:
			out = append(out, s[start:i])
			start = i + 1
			if once {
				return append(out, s[start:])
			}
		}
	}
	return append(out, s[start:])
}

func calendarTime(v string, loc *time.Location) (string, time.Time) {
	if t, err := time.ParseInLocation("20060102", v, loc); err == nil {
		return t.Format("2006-01-02"), t
	}
	for _, suffix := range []string{"", "Z0700", "Z07:00"} {
		if t, err := time.ParseInLocation("20060102T150405"+suffix, v, loc); err == nil {
			layout := "2006-01-02T15:04:05"
			if suffix != "" {
				layout += "Z07:00"
			}
			return t.Format(layout), t
		}
	}
	return v, time.Time{}
}

func parseCalendar(ctx context.Context, b []byte, o Options) (any, error) {
	items := []any{}
	var item, alarm object
	// Unfold before interpreting parameters or text escapes.
	data := strings.ReplaceAll(string(b), "\r\n", "\n")
	data = strings.NewReplacer("\n ", "", "\n\t", "").Replace(data)
	lines := strings.Split(data, "\n")
	zones := calendarZones(lines)
	for _, line := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		parts := calendarParts(line, ':', true)
		if len(parts) < 2 {
			continue
		}
		v := parts[1]
		attr := calendarParts(parts[0], ';', false)
		key := fieldKey(attr[0])
		if key == "begin" || key == "end" {
			v = strings.ToUpper(v)
		}
		switch key {
		case "begin":
			switch v {
			case "VEVENT", "VTODO", "VJOURNAL":
				item = object{"type": v}
				alarm = nil
			case "VALARM":
				if item != nil {
					alarm = object{}
					item["alarms"] = append(entries(item["alarms"]), alarm)
				}
			}
			continue
		case "end":
			switch v {
			case "VALARM":
				alarm = nil
				continue
			case "VEVENT", "VTODO", "VJOURNAL":
				if item == nil || item["type"] != v {
					continue
				}
				items = append(items, item)
			case "VCALENDAR":
			default:
				continue
			}
			item = nil
			alarm = nil
			continue
		}
		if item == nil {
			continue
		}
		if alarm != nil {
			switch key {
			case "trigger":
				if !o.Raw {
					v, _ = calendarTime(v, o.Location)
				}
				alarm[key] = v
			case "action", "description":
				alarm[key] = calendarText.Replace(v)
			}
			continue
		}
		params := map[string]string{}
		for _, param := range attr[1:] {
			k, value, _ := strings.Cut(param, "=")
			params[strings.ToLower(k)] = strings.Trim(value, "\"")
		}
		zone := params["tzid"]
		switch key {
		case "uid", "summary", "description", "location", "url", "status", "class", "transp", "geo", "duration", "rrule":
			item[key] = calendarText.Replace(v)
		case "priority", "sequence", "percent_complete":
			item[key] = number(v, o.Raw)
		case "organizer", "attendee":
			if strings.HasPrefix(strings.ToUpper(v), "MAILTO:") {
				v = v[7:]
			}
			address := object{"address": v}
			if params["cn"] != "" {
				address["name"] = params["cn"]
			}
			for _, k := range []string{"role", "partstat", "rsvp"} {
				if val := params[k]; val != "" {
					address[k] = val
					if k == "rsvp" && !o.Raw {
						address[k] = strings.EqualFold(val, "TRUE")
					}
				}
			}
			if key == "organizer" {
				item[key] = address
			} else {
				item["attendees"] = append(entries(item["attendees"]), address)
			}
		case "exdate", "rdate", "categories":
			if zone != "" {
				item[key+"_tzid"] = zone
			}
			for _, s := range calendarParts(v, ',', false) {
				if s == "" {
					continue
				}
				if key == "categories" {
					s = calendarText.Replace(s)
				} else if !o.Raw {
					s, _ = calendarTime(s, o.Location)
				}
				item[key] = append(entries(item[key]), s)
			}
		case "dtstart", "dtend", "dtstamp", "due", "created", "last_modified", "completed", "recurrence_id":
			item[key] = v
			if zone != "" {
				item[key+"_tzid"] = zone
			}
			if o.Raw {
				continue
			}
			loc := o.Location
			if zone != "" {
				loc = time.UTC
			}
			iso, t := calendarTime(v, loc)
			item[key] = iso
			item[key+"_epoch"], item[key+"_epoch_utc"] = nil, nil
			if t.IsZero() {
				continue
			}
			if strings.HasSuffix(v, "Z") || len(v) > 15 || zone == "UTC" || zone == "Etc/UTC" || zone == "Etc/GMT" || zone == "GMT" {
				item[key+"_epoch_utc"] = t.Unix()
			} else if zone == "" {
				item[key+"_epoch"] = t.Unix()
			} else if offset, ok := zones[zone].offsetAt(t); ok {
				item[key+"_epoch_utc"] = t.Unix() - int64(offset)
			}
		}
	}
	return items, nil
}

// Resolve wall times from the embedded VTIMEZONE rather than the host's
// timezone database. A provider's TZID need not be an IANA identifier.
type calendarRule struct {
	start   time.Time
	until   time.Time
	offset  int
	month   time.Month
	ordinal int
	weekday time.Weekday
}
type calendarZone []calendarRule

func calendarZones(lines []string) map[string]calendarZone {
	zones := map[string]calendarZone{}
	var id string
	var rule calendarRule
	inside := false
	var from, to, invalid bool
	for _, line := range lines {
		key, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.ToUpper(key)
		if key == "BEGIN" || key == "END" {
			v = strings.ToUpper(v)
		}
		if key == "BEGIN" && v == "VTIMEZONE" {
			invalid = false
			inside = true
			id = ""
			continue
		}
		if !inside {
			continue
		}
		switch key {
		case "TZID":
			id = v
		case "BEGIN":
			rule = calendarRule{}
			from, to = false, false
		case "DTSTART":
			_, rule.start = calendarTime(v, time.UTC)
		case "TZOFFSETFROM":
			_, err := time.Parse("-0700", v)
			from = err == nil
		case "TZOFFSETTO":
			if t, err := time.Parse("-0700", v); err == nil {
				_, rule.offset = t.Zone()
				to = true
			}
		case "RRULE":
			for _, piece := range strings.Split(v, ";") {
				k, value, _ := strings.Cut(piece, "=")
				switch k {
				case "UNTIL":
					_, rule.until = calendarTime(value, time.UTC)
				case "BYMONTH":
					n, _ := strconv.Atoi(value)
					if n >= 1 && n <= 12 {
						rule.month = time.Month(n)
					}
				case "BYDAY":
					if len(value) < 3 {
						continue
					}
					days := []string{"SU", "MO", "TU", "WE", "TH", "FR", "SA"}
					for i, d := range days {
						if strings.HasSuffix(value, d) {
							rule.weekday = time.Weekday(i)
							n, _ := strconv.Atoi(value[:len(value)-2])
							if n >= -5 && n <= 5 {
								rule.ordinal = n
							}
						}
					}
				}
			}
		case "END":
			if v == "VTIMEZONE" {
				inside = false
				if invalid {
					delete(zones, id)
				}
			} else if (v == "STANDARD" || v == "DAYLIGHT") && id != "" {
				if !from || !to || rule.start.IsZero() {
					invalid = true
					continue
				}
				zones[id] = append(zones[id], rule)
			}
		}
	}
	return zones
}

func (z calendarZone) offsetAt(t time.Time) (int, bool) {
	var last time.Time
	offset := 0
	for _, r := range z {
		if r.start.After(t) {
			continue
		}
		candidate := r.start
		if r.month != 0 && r.ordinal != 0 {
			lastYear := t.Year()
			if !r.until.IsZero() {
				lastYear = min(lastYear, r.until.Year())
			}
			for year := lastYear; year >= lastYear-1; year-- {
				first := time.Date(year, r.month, 1, r.start.Hour(), r.start.Minute(), r.start.Second(), 0, time.UTC)
				delta := (int(r.weekday-first.Weekday())+7)%7 + 7*(r.ordinal-1)
				if r.ordinal < 0 {
					end := first.AddDate(0, 1, -1)
					delta = end.Day() - 1 - (int(end.Weekday()-r.weekday)+7)%7 + 7*(r.ordinal+1)
				}
				date := first.AddDate(0, 0, delta)
				if date.Month() == r.month && !date.After(t) && date.After(candidate) && (r.until.IsZero() || !date.After(r.until)) {
					candidate = date
					break
				}
			}
		}
		if candidate.After(last) {
			last = candidate
			offset = r.offset
		}
	}
	return offset, !last.IsZero()
}
