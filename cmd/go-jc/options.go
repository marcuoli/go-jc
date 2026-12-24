package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

type lineRange struct {
	start, end *int
}

func parseRange(s string) (lineRange, error) {
	from, to, _ := strings.Cut(s, ":")
	var bounds lineRange
	if from != "" {
		n, err := strconv.Atoi(from)
		if err != nil {
			return bounds, err
		}
		bounds.start = &n
	}
	if to != "" {
		n, err := strconv.Atoi(to)
		if err != nil {
			return bounds, err
		}
		bounds.end = &n
	}
	return bounds, nil
}

func bound(value *int, size, fallback int) int {
	if value == nil {
		return fallback
	}
	n := *value
	if n < 0 {
		n += size
	}
	return min(max(0, n), size)
}

// Positive slices can end before EOF. Negative indexes need a bounded
// snapshot, since their positions depend on the number of lines.
func (b lineRange) apply(in io.Reader) (io.Reader, error) {
	if b.start == nil && b.end == nil {
		return in, nil
	}
	if b.start != nil && *b.start < 0 || b.end != nil && *b.end < 0 {
		const limit = 64 << 20
		data, err := io.ReadAll(io.LimitReader(in, limit+1))
		if err != nil {
			return nil, err
		}
		if len(data) > limit {
			return nil, errors.New("negative slice exceeds 64 MiB")
		}
		size := bytes.Count(data, []byte{'\n'})
		if len(data) > 0 && data[len(data)-1] != '\n' {
			size++
		}
		start, end := bound(b.start, size, 0), bound(b.end, size, size)
		b.start, b.end = &start, &end
		in = bytes.NewReader(data)
	}
	return &slicedReader{reader: bufio.NewReader(in), bounds: b}, nil
}

type slicedReader struct {
	reader  *bufio.Reader
	bounds  lineRange
	line    int
	pending []byte
}

func (r *slicedReader) Read(p []byte) (int, error) {
	for len(r.pending) == 0 {
		if r.bounds.end != nil && r.line >= *r.bounds.end {
			return 0, io.EOF
		}
		chunk, err := r.reader.ReadSlice('\n')
		if err != nil && err != bufio.ErrBufferFull && err != io.EOF {
			return 0, err
		}
		if len(chunk) == 0 {
			return 0, io.EOF
		}
		if r.bounds.start == nil || r.line >= *r.bounds.start {
			r.pending = chunk
		}
		if err != bufio.ErrBufferFull {
			r.line++
		}
	}
	n := copy(p, r.pending)
	r.pending = r.pending[n:]
	return n, nil
}

type metadata struct {
	lineRange
	command, inputs []string
	status          int
	warned          bool
}

func (m *metadata) applyTo(data any, parser string, meta bool, success *bool, warn func(string)) any {
	fields := map[string]any{}
	if meta {
		fields["parser"] = parser
		fields["timestamp"] = float64(time.Now().UnixNano()) / 1e9
		fields["slice_start"], fields["slice_end"] = m.start, m.end
		if len(m.command) > 0 {
			fields["magic_command"], fields["magic_command_exit"] = m.command, m.status
		}
		if len(m.inputs) > 0 {
			fields["input_list"] = m.inputs
		}
	}
	if success != nil {
		fields["success"] = *success
	}
	add := func(item any) {
		if row, ok := item.(map[string]any); ok {
			if _, exists := row["_jc_meta"]; exists && !m.warned {
				warn("The parsed data has a _jc_meta field. It is replaced by the jc metadata (-M).")
				m.warned = true
			}
			row["_jc_meta"] = fields
		}
	}
	if rows, ok := data.([]any); ok {
		if len(rows) == 0 {
			rows = append(rows, map[string]any{})
		}
		for _, r := range rows {
			add(r)
		}
		return rows
	}
	add(data)
	return data
}

func streamMessage(parser string, err error) string {
	if strings.HasPrefix(err.Error(), "ParseError: ") || strings.HasPrefix(err.Error(), "KeyError: ") {
		return err.Error()
	}
	switch parser {
	case "syslog-s", "syslog-bsd-s":
		return "ParseError: Not syslog data"
	case "cef-s":
		return "ParseError: Could not parse record. Is it valid CEF format?"
	case "clf-s":
		return "ParseError: Not Common Log Format data"
	case "csv-s", "csv-ih-s", "tsv-s", "tsv-ih-s":
		return "ParseError: " + strings.Replace(err.Error(), "streaming TSV", "streaming CSV", 1)
	case "ls-s":
		return "ParseError: Not ls -l data"
	case "git-log-s":
		return "ParseError: Not git_log_s data"
	case "ping-s":
		if err.Error() == "Could not detect ping OS" {
			return "ParseError: " + err.Error()
		}
		return "IndexError: list index out of range"
	}
	return "ParseError: Not " + strings.TrimSuffix(parser, "-s") + " data"
}
