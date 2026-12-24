package jc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Bound each multiline record independently so a corrupt archive cannot
// turn the streaming path into an unbounded buffer.
func streamMessages(ctx context.Context, name string, r io.Reader, o Options, emit func(Record) error) error {
	raw := o.Raw
	prefix := "commit "
	parse := func(block string, raw bool) (any, error) { return commitRecord(block, o) }
	if name == "mbox-s" {
		prefix = "From "
		parse = func(block string, raw bool) (any, error) { return mailRecord(block, raw, o.Location) }
	}
	scanner := bufio.NewScanner(contextReader{ctx, r})
	scanner.Buffer(nil, 16<<20)
	var block strings.Builder
	flush := func() error {
		if block.Len() == 0 {
			return nil
		}
		record, err := parse(block.String(), raw)
		if err != nil {
			return err
		}
		block.Reset()
		return emit(Record{Data: record})
	}
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return err
		}
		line := scanner.Text()
		if strings.HasPrefix(line, prefix) && (name != "mbox-s" || envelopeTime.MatchString(line)) || name == "git-log-s" && gitOne.MatchString(line) {
			if err := flush(); err != nil {
				return err
			}
		} else if block.Len() == 0 {
			if line == "" {
				continue
			}
			if name == "mbox-s" && !o.buffered {
				continue
			}
			if err := o.rejected(line, errors.New("missing message header")); err != nil {
				return err
			}
			continue
		}
		if block.Len()+len(line) > 16<<20 {
			return errors.New("message exceeds 16 MiB")
		}
		block.WriteString(line)
		block.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	return flush()
}

var gitOne = regexp.MustCompile("^[a-f0-9]{7,64} ")
var gitSummary = regexp.MustCompile("^(\\d+) files? changed")
var gitChange = regexp.MustCompile("(\\d+) (insertion|deletion)")
var gitStat = regexp.MustCompile(`^ (.+) *\| *(\S+)`)
var gitNumbers = regexp.MustCompile("^([0-9-]+)\\t([0-9-]+)\\t(.+)$")
var gitPath = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"")

func commitRecord(block string, o Options) (any, error) {
	lines := strings.Split(block, "\n")
	row := object{}
	stats := object{}
	var message, files []string
	var fileStats, notes []object
	var note *strings.Builder
	first := lines[0]
	if strings.HasPrefix(first, "commit ") {
		row["commit"] = strings.TrimPrefix(first, "commit ")
	} else {
		hash, msg, _ := strings.Cut(first, " ")
		row["commit"] = hash
		message = append(message, msg)
	}
	for i, line := range lines[1:] {
		s := strings.TrimSpace(line)
		if strings.HasPrefix(line, "diff --") {
			row["patch"] = strings.TrimRight(strings.Join(lines[i+1:], "\n"), "\n")
			break
		}
		if strings.HasPrefix(line, "Notes") && strings.HasSuffix(line, ":") {
			note = &strings.Builder{}
			ref := strings.Trim(strings.TrimPrefix(s, "Notes"), " ():")
			notes = append(notes, object{"ref": nullable(ref), "text": note})
			continue
		}
		if m := gitSummary.FindStringSubmatch(s); m != nil && !strings.Contains(s, "|") {
			stats["files_changed"] = number(m[1], o.Raw)
			stats["insertions"], stats["deletions"] = number("0", o.Raw), number("0", o.Raw)
			for _, v := range gitChange.FindAllStringSubmatch(s, -1) {
				stats[v[2]+"s"] = number(v[1], o.Raw)
			}
			continue
		}
		change := object{}
		path := ""
		if m := gitStat.FindStringSubmatch(line); m != nil && !strings.HasPrefix(line, "    ") {
			if len(fileStats) > 0 && fileStats[0]["insertions"] != nil {
				continue
			}
			path = strings.TrimRight(m[1], " ")
			change["lines_changed"] = raidNumber(m[2], o.Raw)
		} else if m := gitNumbers.FindStringSubmatch(line); m != nil {
			path = m[3]
			change["insertions"], change["deletions"] = raidNumber(m[1], o.Raw), raidNumber(m[2], o.Raw)
		} else if strings.HasPrefix(line, " create mode ") || strings.HasPrefix(line, " delete mode ") {
			path = s
			change["lines_changed"] = nil
		}
		if path != "" {
			path = gitPath.ReplaceAllStringFunc(path, func(v string) string {
				if unquoted, e := strconv.Unquote(v); e == nil {
					if !utf8.ValidString(unquoted) {
						var safe strings.Builder
						for len(unquoted) > 0 {
							r, n := utf8.DecodeRuneInString(unquoted)
							if r == utf8.RuneError && n == 1 {
								fmt.Fprintf(&safe, "\\x%02x", unquoted[0])
							} else {
								safe.WriteRune(r)
							}
							unquoted = unquoted[n:]
						}
						return safe.String()
					}
					return unquoted
				}
				return v
			})
			change["name"] = path
			files = append(files, path)
			fileStats = append(fileStats, change)
			continue
		}
		if strings.HasPrefix(line, "    ") {
			if note != nil {
				note.WriteString(line[4:])
				note.WriteByte('\n')
			} else {
				message = append(message, line[4:])
			}
			continue
		}
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Author", "Commit":
			key := "author"
			if k == "Commit" {
				key = "commit_by"
			}
			if ix := strings.LastIndex(v, "<"); ix >= 0 {
				row[key] = nullable(strings.TrimSpace(v[:ix]))
				row[key+"_email"] = nullable(strings.TrimSuffix(v[ix+1:], ">"))
			} else {
				row[key] = nullable(v)
			}
		case "Date", "AuthorDate":
			row["date"] = v
			if !o.Raw {
				row["epoch"], row["epoch_utc"] = nil, nil
				if ts, e := time.Parse("Mon Jan _2 15:04:05 2006 -0700", v); e == nil {
					row["epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, o.Location).Unix()
					if _, offset := ts.Zone(); offset == 0 {
						row["epoch_utc"] = ts.Unix()
					}
				}
			}
		case "CommitDate":
			row["commit_by_date"] = v
		case "Merge":
			row["merge"] = v
		}
	}
	if len(fileStats) > 0 {
		stats["files"], stats["file_stats"] = files, fileStats
	}
	if len(stats) > 0 {
		row["stats"] = stats
	}
	if len(notes) > 0 {
		for _, item := range notes {
			item["text"] = strings.TrimRight(item["text"].(*strings.Builder).String(), "\n")
		}
		row["notes"] = notes
	}
	if msg := strings.TrimRight(strings.Join(message, "\n"), "\n"); msg != "" || gitOne.MatchString(first) {
		row["message"] = msg
	}
	return row, nil
}

var envelopeTime = regexp.MustCompile(" [A-Za-z]{3} [A-Za-z]{3} +[0-9]{1,2} [0-9]{1,2}:[0-9]{2}:[0-9]{2} ")

func mailRecord(block string, raw bool, loc *time.Location) (any, error) {
	envelope, rest, _ := strings.Cut(block, "\n")
	pos := envelopeTime.FindStringIndex(envelope)
	if pos == nil || pos[0] < 5 {
		return nil, errors.New("malformed mail envelope")
	}
	sender, date := strings.TrimSpace(envelope[5:pos[0]]), envelope[pos[0]+1:]
	head, body, _ := strings.Cut(rest, "\n\n")
	if strings.HasSuffix(body, "\n\n") {
		body = strings.TrimSuffix(body, "\n")
	}
	headers := []map[string]string{}
	for _, line := range strings.Split(head, "\n") {
		if len(headers) > 0 && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			h := headers[len(headers)-1]
			if raw {
				h["value"] += "\n" + line
				continue
			}
			h["value"] = strings.TrimSpace(h["value"] + " " + strings.TrimSpace(line))
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, errors.New("invalid mail header")
		}
		headers = append(headers, map[string]string{"name": strings.ToLower(k), "value": strings.TrimSpace(v)})
	}
	row := map[string]any{"envelope": envelope, "envelope_sender": sender, "envelope_date": date, "headers": headers, "body": body, "from": nil, "to": nil, "subject": nil, "date": nil, "message_id": nil}
	if sender == "-" {
		row["envelope_sender"] = nil
	}
	for _, h := range headers {
		key := strings.ReplaceAll(h["name"], "-", "_")
		switch key {
		case "subject", "from", "to", "date", "message_id":
			if row[key] == nil {
				row[key] = h["value"]
			}
		}
	}
	if !raw {
		row["envelope_date_epoch"] = nil
		row["envelope_date_epoch_utc"] = nil
		row["date_epoch_utc"] = nil
		if ts, err := time.ParseInLocation(time.ANSIC, date, loc); err == nil {
			row["envelope_date_epoch"] = ts.Unix()
		} else if ts, err := time.Parse(time.UnixDate, date); err == nil {
			row["envelope_date_epoch_utc"] = ts.Unix()
		}
		if s, ok := row["date"].(string); ok {
			if ts, err := mail.ParseDate(s); err == nil && !strings.HasSuffix(s, ".") {
				row["date_epoch_utc"] = ts.Unix()
			}
		}
		var decoder mime.WordDecoder
		for _, k := range []string{"subject", "from", "to"} {
			row[k+"_decoded"] = nil
			if s, ok := row[k].(string); ok {
				decoded, err := decoder.DecodeHeader(s)
				if err == nil {
					row[k+"_decoded"] = decoded
				}
			}
		}
	}
	return row, nil
}

var cefKey = regexp.MustCompile("(^| )([A-Za-z0-9_.-]+)=")

var cefEscape = strings.NewReplacer("\\\\", "\\", "\\=", "=", "\\|", "|", "\\n", "\n", "\\r", "\r", "\\\"", "\"", "\\]", "]")

func cef(line string, raw bool, loc *time.Location) map[string]any {
	_, s, ok := strings.Cut(line, "CEF:")
	parts := []string{}
	start := 0
	for i := 0; i < len(s) && len(parts) < 7; i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '|' {
			field := s[start:i]
			if !raw {
				field = cefEscape.Replace(field)
			}
			parts = append(parts, field)
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	if !ok || len(parts) != 8 {
		return map[string]any{"unparsable": line}
	}
	row := map[string]any{"CEFVersion": number(parts[0], raw)}
	for i, k := range []string{"deviceVendor", "deviceProduct", "deviceVersion", "deviceEventClassId", "name", "agentSeverity"} {
		row[k] = parts[i+1]
	}
	ext := parts[7]
	keys := cefKey.FindAllStringSubmatchIndex(ext, -1)
	for i, index := range keys {
		end := len(ext)
		if i+1 < len(keys) {
			end = keys[i+1][0]
		}
		key := ext[index[4]:index[5]]
		v := ext[index[1]:end]
		if !raw {
			v = strings.TrimSpace(v)
		}
		bad := -1
		for j := 0; j < len(v); j++ {
			if v[j] == '\\' {
				j++
				continue
			}
			if v[j] == '=' {
				bad = j
			}
		}
		if bad >= 0 {
			if bad > 0 && !strings.Contains(v[:bad], "=") && bad+1 < len(v) {
				key = v[:bad]
				if !raw {
					key = strings.TrimLeft(key, "\"")
				}
				v = v[bad+1:]
			} else if strings.HasPrefix(v, "\"") {
				key = v[1:bad]
				if raw {
					key = v[:bad]
				}
				v = v[bad+1:]
			} else if j := strings.LastIndexByte(v[:bad], '='); j >= 0 {
				key = v[j+1 : bad]
				if !raw {
					key = strings.ReplaceAll(key, "&", "_")
				}
				v = v[bad+1:]
			} else {
				continue
			}
		}
		if key != "" {
			if !raw {
				key = strings.NewReplacer(".", "_", "-", "_", "/", "_").Replace(key)
			}
			if raw {
				row[key] = v
			} else {
				row[key] = cefEscape.Replace(v)
			}
		}
	}
	if !raw {

		row["deviceEventClassIdNum"] = nil
		switch strings.ToLower(parts[6]) {
		case "low", "medium", "high", "very-high":
			row["agentSeverityString"] = parts[6]
			row["agentSeverityNum"] = nil
		}
		for k, v := range row {
			s, ok := v.(string)
			if !ok {
				continue
			}
			switch k {
			case "spt", "dpt", "in", "out", "eventId", "cnt", "cn1", "cn2", "cn3":
				row[k] = number(s, false)
			case "cfp1", "cfp2", "cfp3", "cfp4":
				row[k] = rate(s, false)
			case "start", "end", "rt", "deviceCustomDate1", "deviceCustomDate2":
				row[k+"_epoch"] = nil
				row[k+"_epoch_utc"] = nil
				if n, e := strconv.ParseInt(s, 10, 64); e == nil {
					if len(s) > 10 {
						n /= 1000
					}
					row[k+"_epoch"] = n
				} else if ts, e := time.ParseInLocation("Jan 02 2006 15:04:05", strings.TrimSuffix(s, " UTC"), loc); e == nil {
					row[k+"_epoch"] = ts.Unix()
					if strings.HasSuffix(s, " UTC") {
						_, offset := ts.Zone()
						row[k+"_epoch_utc"] = ts.Unix() + int64(offset)
					}
				}
			}
		}
		for k, v := range row {
			base, ok := strings.CutSuffix(k, "Label")
			if !ok || row[base] == nil {
				continue
			}
			name := strings.NewReplacer("-", "_", ".", "_", "/", "_").Replace(strings.Join(strings.Fields(asText(v)), "_"))
			if name == "" || name == base {
				continue
			}
			for _, suffix := range []string{"", "_epoch", "_epoch_utc"} {
				if val, found := row[base+suffix]; found {
					row[name+suffix] = val
					delete(row, base+suffix)
				}
			}
			delete(row, k)
		}
		if n, ok := number(parts[4], false).(int64); ok {
			row["deviceEventClassIdNum"] = n
		}
		if n, ok := number(parts[6], false).(int64); ok {
			row["agentSeverityNum"] = n
			switch {
			case n <= 3:
				row["agentSeverityString"] = "Low"
			case n <= 6:
				row["agentSeverityString"] = "Medium"
			case n <= 8:
				row["agentSeverityString"] = "High"
			default:
				row["agentSeverityString"] = "Very-High"
			}
		}
	}
	return row
}
