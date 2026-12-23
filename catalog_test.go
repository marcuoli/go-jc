package jc_test

import (
	"encoding/json"
	jc "github.com/marcuoli/go-jc"
	"strings"
	"testing"
)

func TestFreeUnits(t *testing.T) {
	s := "total used free shared buff/cache available\nMem: 3.7G 237M 1K 1.2M 0B 512K\n"
	r, err := jc.Parse("free", []byte(s+s))
	if err != nil {
		t.Fatal(err)
	}
	var rows []struct {
		Shared     int
		TotalBytes int64 `json:"total_bytes"`
	}
	if err = r.Decode(&rows); err != nil || len(rows) != 2 || rows[0].Shared != 1229 || rows[1].TotalBytes != 3972844748 {
		t.Fatal(rows, err)
	}
}

func TestCatalog(t *testing.T) {
	entries := jc.Catalog()
	if len(entries) != 208 {
		t.Fatal(len(entries))
	}
	for _, entry := range entries {
		for _, prefix := range entry.Commands {
			if got, ok := jc.CommandParser(strings.Fields(prefix)); !ok || "--"+got != entry.Argument {
				t.Errorf("%q resolved to %s, want %s", prefix, got, entry.Argument)
			}
		}
	}
	if _, ok := jc.CommandParser([]string{"unknown"}); ok {
		t.Fatal("accepted unknown command")
	}
}

func FuzzCapture(f *testing.F) {
	entries := jc.Catalog()
	for i := range entries {
		f.Add(uint8(i), "\n!\n0:\nNaN Inf\na b c\n\x00")
	}
	f.Fuzz(func(t *testing.T, idx uint8, input string) {
		p := entries[int(idx)%len(entries)]
		name := strings.TrimPrefix(p.Argument, "--")
		check := func(data any) error {
			_, err := json.Marshal(data)
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			return err
		}
		if p.Streaming {
			_ = jc.Stream(t.Context(), name, strings.NewReader(input), func(row jc.Record) error { return check(row.Data) })
			return
		}
		r, err := jc.Parse(name, []byte(input))
		if err == nil {
			_ = check(r.Data)
		}
	})
}
