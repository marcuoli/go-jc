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

var malformed = map[string][]string{
	"toml":     {"x = nan", "x = [1, +inf]"},
	"lsblk":    {"NAME\u00a0SIZE\na 1\n"},
	"dig":      {";; OPT SECTION:\nx\n"},
	"ntpq":     {"a b\n| |x|\n", "a b when\n|x|y| |\n"},
	"tnsnames": {"X=(description=(source_route=yes)(address=(source_route=yes)(address=(host=a))))", "X=(address=(extra=(address=(host=a))))"},
}

func TestStructuredFields(t *testing.T) {
	for _, tc := range []struct{ parser, input, fragment string }{
		{"nmcli", "TEAM.CONFIG: {\"id\":9007199254740993}\n", `"id":9007199254740993`},
		{"ipconfig", "Adapters: x\nEthernet adapter Test:\n", `"name":"Test"`},
		{"tnsnames", "X=(description=(source_route=yes)(address_list=(address=(host=a))(address=(host=b))))", `"hops":[{"host":"a"},{"host":"b"}]`},
	} {
		r, err := jc.Parse(tc.parser, []byte(tc.input))
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(r.Data)
		if err != nil || !strings.Contains(string(b), tc.fragment) {
			t.Errorf("%s: %s (%v)", tc.parser, b, err)
		}
	}
}

func TestMalformedCapture(t *testing.T) {
	for name, inputs := range malformed {
		for _, s := range inputs {
			for _, raw := range []bool{false, true} {
				if _, err := jc.Parse(name, []byte(s), jc.WithRaw(raw)); err == nil {
					t.Errorf("%s raw=%v accepted %q", name, raw, s)
				}
			}
		}
	}
}

func FuzzCapture(f *testing.F) {
	fuzzCatalog(f, jc.Catalog())
}

func FuzzExtendedCapture(f *testing.F) {
	fuzzCatalog(f, jc.ExtendedCatalog()[len(jc.Catalog()):])
}

func fuzzCatalog(f *testing.F, entries []jc.ParserInfo) {
	for i := range entries {
		f.Add(uint8(i), "\n!\n0:\nNaN Inf\na b c\n\x00")
		for _, s := range malformed[strings.TrimPrefix(entries[i].Argument, "--")] {
			f.Add(uint8(i), s)
		}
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
