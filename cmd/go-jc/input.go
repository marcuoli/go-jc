package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"unicode/utf8"

	jc "github.com/marcuoli/go-jc"
)

// Text input follows Python's backslashreplace decoding. ReadRune retains
// incomplete UTF-8 across reads. Preserve original bytes for binary parsers.
type textInput struct {
	r       *bufio.Reader
	pending []byte
}

func (t *textInput) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	n := copy(p, t.pending)
	t.pending = t.pending[n:]
	for n < len(p) && (n == 0 || t.r.Buffered() > 0) {
		b, err := t.r.Peek(1)
		if err != nil {
			if n > 0 {
				return n, nil
			}
			return 0, err
		}
		first := b[0]
		if first < utf8.RuneSelf {
			p[n], _ = t.r.ReadByte()
			n++
			continue
		}
		r, size, err := t.r.ReadRune()
		if err != nil {
			return n, err
		}
		var buf [utf8.UTFMax]byte
		if size == 1 && r == utf8.RuneError {
			const hex = "0123456789abcdef"
			buf = [4]byte{'\\', 'x', hex[first>>4], hex[first&15]}
			size = 4
		} else {
			utf8.EncodeRune(buf[:], r)
		}
		k := copy(p[n:], buf[:size])
		n += k
		if k < size {
			t.pending = append(t.pending, buf[k:size]...)
		}
	}
	return n, nil
}

func splitSlurp(data []byte, eof bool) (int, []byte, error) {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		n := i + 1
		if data[i] == '\r' {
			if n == len(data) && !eof {
				return 0, nil, nil
			}
			if n < len(data) && data[n] == '\n' {
				n++
			}
		}
		return n, data[:i], nil
	}
	if eof && len(data) > 0 {
		return len(data), data, nil
	}
	return 0, nil, nil
}

// OpenRoot prevents aliases and symlinks from resolving outside procfs.
// Validate every argument before opening the first file.
func readProc(names []string) ([][]byte, error) {
	for _, name := range names {
		if !strings.HasPrefix(name, "/proc/") || path.Clean(name) != name || strings.Contains(name, "\\") {
			return nil, fmt.Errorf("%q is not a /proc file", name)
		}
	}
	root, err := os.OpenRoot("/proc")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	limit := int64(64 << 20)
	var data [][]byte
	for _, name := range names {
		f, err := root.Open(strings.TrimPrefix(name, "/proc/"))
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		f.Close()
		if err != nil {
			return nil, err
		}
		limit -= int64(len(b))
		if limit < 0 {
			return nil, fmt.Errorf("proc input exceeds 64 MiB")
		}
		data = append(data, b)
	}
	return data, nil
}

func procRows(names []string, files [][]byte, opts []jc.Option) ([]any, error) {
	var rows []any
	for i, b := range files {
		r, err := jc.ParseReader(context.Background(), "proc", &textInput{r: bufio.NewReader(bytes.NewReader(b))}, opts...)
		if err != nil {
			return nil, err
		}
		add := func(item any) {
			if m, ok := item.(map[string]any); ok {
				m["_file"] = names[i]
			}
		}
		if list, ok := r.Data.([]any); ok {
			for _, item := range list {
				add(item)
			}
		} else {
			add(r.Data)
		}
		rows = append(rows, r.Data)
	}
	return rows, nil
}
