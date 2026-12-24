package jc_test

import (
	"strings"
	"testing"

	jc "github.com/marcuoli/go-jc"
)

func TestCEFExtensionNamedUnparsable(t *testing.T) {
	const text = "CEF:0|V|P|1|1|Event|5|unparsable=ok\n"
	for _, raw := range []bool{true, false} {
		opts := []jc.Option{jc.WithStrict(true), jc.WithRaw(raw)}
		r, err := jc.Parse("cef", []byte(text), opts...)
		if err != nil || r.State != jc.Success || len(r.Diagnostics) != 0 {
			t.Fatal(r, err)
		}
		count := 0
		err = jc.Stream(t.Context(), "cef-s", strings.NewReader(text), func(r jc.Record) error {
			count++
			if r.Data.(map[string]any)["unparsable"] != "ok" {
				t.Fatal(r)
			}
			return nil
		}, opts...)
		if err != nil || count != 1 {
			t.Fatal(count, err)
		}
	}
}

func TestPartial(t *testing.T) {
	const text = "Jan  1 12:30:15 db app: ok\n\nbad line\n"
	r, err := jc.Parse("syslog-bsd", []byte(text))
	if err != nil || r.State != jc.Partial || len(r.Diagnostics) != 1 || r.Diagnostics[0].Line != 3 {
		t.Fatal(r, err)
	}
	r, err = jc.Parse("syslog-bsd", []byte(text), jc.WithStrict(true))
	if err == nil || r.State != jc.Partial {
		t.Fatal(r, err)
	}
	count := 0
	err = jc.Stream(t.Context(), "syslog-bsd-s", strings.NewReader(text), func(jc.Record) error { count++; return nil }, jc.WithStrict(true))
	if err == nil || count != 1 {
		t.Fatal(count, err)
	}
}
