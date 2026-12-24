package jc_test

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"

	jc "github.com/marcuoli/go-jc"
)

func difference(a, b any) string {
	if rows, ok := a.([]any); ok {
		if other, ok := b.([]any); ok {
			for i := range min(len(rows), len(other)) {
				if !reflect.DeepEqual(rows[i], other[i]) {
					return fmt.Sprintf("[%d]%s", i, difference(rows[i], other[i]))
				}
			}
			return fmt.Sprintf("length %d vs %d", len(rows), len(other))
		}
	}
	if row, ok := a.(map[string]any); ok {
		if other, ok := b.(map[string]any); ok {
			for k, v := range row {
				if w, exists := other[k]; !exists {
					return "extra " + k
				} else if !reflect.DeepEqual(v, w) {
					return "." + k + " " + difference(v, w)
				}
			}
			for k := range other {
				if _, exists := row[k]; !exists {
					return "missing " + k
				}
			}
		}
	}
	return fmt.Sprintf("%.60v vs %.60v", a, b)
}

// TestUpstreamPairs screens same-stem pairs referenced in upstream test
// modules. Individual Python tests may apply flags or normalize volatile fields.
// A discrepancy here needs investigation against the actual test invocation.
func TestUpstreamPairs(t *testing.T) {
	file := os.Getenv("JC_REFERENCE_ZIP")
	if file == "" {
		t.Skip("set JC_REFERENCE_ZIP to the jc v1.27.0 source zip")
	}
	z, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	base := "jc-" + jc.ReferenceVersion + "/tests/"
	pattern := regexp.MustCompile("fixtures/[^'\"\\n]+[.]out")
	discovered, matched, checked := 0, 0, 0
	for _, p := range jc.Catalog() {
		if p.Streaming {
			continue
		}
		name := strings.TrimPrefix(p.Argument, "--")
		source, e := fs.ReadFile(z, base+"test_"+p.Name+".py")
		if e != nil {
			continue
		}
		seen := map[string]bool{}
		for _, path := range pattern.FindAllString(string(source), -1) {
			if seen[path] {
				continue
			}
			seen[path] = true
			input, e := fs.ReadFile(z, base+path)
			if e != nil {
				continue
			}
			want, e := fs.ReadFile(z, base+strings.TrimSuffix(path, ".out")+".json")
			if e != nil || !json.Valid(want) {
				continue
			}
			discovered++
			t.Run(name+"/"+path, func(t *testing.T) {
				checked++
				var opts []jc.Option
				// These captures use Pacific wall time. Apply the historical
				// DST offset without changing the host timezone.
				switch name {
				case "upower", "ipconfig", "mdadm", "vmstat", "ls", "git-log", "dig", "last", "stat", "rsync", "dir", "who", "date", "syslog", "cef", "certbot", "tune2fs", "mbox", "timedatectl":
					loc, e := time.LoadLocation("America/Los_Angeles")
					if e != nil {
						t.Fatal(e)
					}
					opts = append(opts, jc.WithLocation(loc))
				}
				result, e := jc.Parse(name, input, opts...)
				if e != nil {
					t.Error(e)
					return
				}
				got, e := json.Marshal(result.Data)
				if e != nil {
					t.Error(e)
					return
				}
				if !reflect.DeepEqual(decode(t, got), decode(t, want)) {
					t.Error(difference(decode(t, got), decode(t, want)))
					return
				}
				matched++
			})
		}
	}
	t.Logf("matched %d of %d upstream pairs screened", matched, checked)
	if discovered != 1063 {
		t.Fatalf("jc %s: discovered %d fixture pairs, want 1063", jc.ReferenceVersion, discovered)
	}
}
