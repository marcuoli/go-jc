package jc

import (
	"bufio"
	"context"
	"errors"
	"io"
	"mime"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// Bound each multiline record independently so a corrupt archive cannot
// turn the streaming path into an unbounded buffer.
func streamMessages(ctx context.Context, name string, r io.Reader, raw bool, emit func(Record) error) error {
	prefix := "commit "
	parse := commitRecord
	if name == "mbox-s" {
		prefix = "From "
		parse = mailRecord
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
		if strings.HasPrefix(line, prefix) {
			if err := flush(); err != nil {
				return err
			}
		} else if block.Len() == 0 {
			if line == "" {
				continue
			}
			return errors.New("missing message header")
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

func commitRecord(block string, raw bool) (any, error) {
	head, message, _ := strings.Cut(block, "\n\n")
	lines := strings.Split(head, "\n")
	row := map[string]any{"commit": strings.TrimPrefix(lines[0], "commit "), "message": strings.TrimSpace(strings.ReplaceAll(message, "\n    ", "\n"))}
	for _, line := range lines[1:] {
		k, v, _ := strings.Cut(line, ":")
		v = strings.TrimSpace(v)
		switch k {
		case "Author":
			a, err := mail.ParseAddress(v)
			if err != nil {
				return nil, err
			}
			row["author"] = a.Name
			row["author_email"] = a.Address
		case "Date":
			row["date"] = v
			if !raw {
				ts, err := time.Parse("Mon Jan _2 15:04:05 2006 -0700", v)
				if err != nil {
					return nil, err
				}
				row["epoch"] = time.Date(ts.Year(), ts.Month(), ts.Day(), ts.Hour(), ts.Minute(), ts.Second(), 0, time.Local).Unix()
				row["epoch_utc"] = ts.Unix()
			}
		case "Merge":
			row["merge"] = strings.Fields(v)
		}
	}
	return row, nil
}

func mailRecord(block string, raw bool) (any, error) {
	envelope, rest, _ := strings.Cut(block, "\n")
	sender, date, ok := strings.Cut(strings.TrimPrefix(envelope, "From "), " ")
	if !ok {
		return nil, errors.New("malformed mail envelope")
	}
	head, body, _ := strings.Cut(rest, "\n\n")
	headers := []map[string]string{}
	for _, line := range strings.Split(head, "\n") {
		if len(headers) > 0 && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			headers[len(headers)-1]["value"] += " " + strings.TrimSpace(line)
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, errors.New("invalid mail header")
		}
		headers = append(headers, map[string]string{"name": strings.ToLower(k), "value": strings.TrimSpace(v)})
	}
	row := map[string]any{"envelope": envelope, "envelope_sender": sender, "envelope_date": date, "headers": headers, "body": body, "from": nil, "to": nil, "subject": nil, "date": nil, "message_id": nil}
	for _, h := range headers {
		key := strings.ReplaceAll(h["name"], "-", "_")
		switch key {
		case "subject", "from", "to", "date", "message_id":
			row[key] = h["value"]
		}
	}
	if !raw {
		row["envelope_date_epoch"] = nil
		row["envelope_date_epoch_utc"] = nil
		row["date_epoch_utc"] = nil
		if ts, err := time.ParseInLocation(time.ANSIC, date, time.Local); err == nil {
			row["envelope_date_epoch"] = ts.Unix()
		}
		if s, ok := row["date"].(string); ok {
			if ts, err := mail.ParseDate(s); err == nil {
				row["date_epoch_utc"] = ts.Unix()
			}
		}
		var decoder mime.WordDecoder
		for _, k := range []string{"subject", "from", "to"} {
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

func cef(line string, raw bool) map[string]any {
	_, s, ok := strings.Cut(line, "CEF:")
	parts := strings.SplitN(s, "|", 8)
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
		row[ext[index[4]:index[5]]] = ext[index[1]:end]
	}
	if !raw {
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
