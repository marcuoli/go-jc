package jc_test

import (
	"errors"
	"strings"
	"testing"

	jc "github.com/marcuoli/go-jc"
)

func TestRecoveryBoundaries(t *testing.T) {
	stop := errors.New("consumer stopped")
	const input = "bad\n-rw-r--r-- 1 user group 12 May 12 12:00 file\n"
	for _, strict := range []bool{false, true} {
		calls := 0
		err := jc.Stream(t.Context(), "ls-s", strings.NewReader(input), func(jc.Record) error {
			t.Fatal("record emitted after stop")
			return nil
		}, jc.WithStrict(strict), jc.WithStreamRecovery(func(line string, cause error) error {
			calls++
			if line != "bad" || cause == nil {
				t.Fatal(line, cause)
			}
			return stop
		}))
		if err == nil || strict && calls != 0 || !strict && (calls != 1 || !errors.Is(err, stop)) {
			t.Fatal(strict, err, calls)
		}
	}
}

func TestExtendedProc(t *testing.T) {
	if len(jc.ExtendedCatalog()) != 263 || len(jc.Catalog()) != 208 {
		t.Fatal("catalog size changed")
	}
	input := []byte("BOOT_IMAGE=/boot/kernel console=tty0 ro console=tty1 -- x=\"two words\"")
	for _, name := range []string{"proc", "proc-cmdline"} {
		r, err := jc.Parse(name, input)
		if err != nil {
			t.Fatal(err)
		}
		m := r.Data.(map[string]any)
		if m["console"] != "tty1" || m["_init_args"].([]any)[0] != "x=two words" || m["_repeated"].(map[string]any)["console"].([]any)[0] != "tty0" {
			t.Fatal(m)
		}
	}
}
