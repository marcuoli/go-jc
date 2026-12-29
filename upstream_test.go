package jc_test

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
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
	claimed := map[string]bool{}
	var rawCases [][2]string
	parsers := append(jc.Catalog(), jc.ParserInfo{Name: "airport", Argument: "--airport"}, jc.ParserInfo{Name: "airport_s", Argument: "--airport-s"})
	for _, p := range parsers {
		if p.Streaming {
			continue
		}
		name := strings.TrimPrefix(p.Argument, "--")
		source, e := fs.ReadFile(z, base+"test_"+p.Name+".py")
		if e != nil && !os.IsNotExist(e) {
			t.Fatal(e)
		}
		seen := map[string]bool{}
		paths := pattern.FindAllString(string(source), -1)
		// Upstream also discovers cases by parser prefix at runtime.
		for _, entry := range z.File {
			if !strings.HasPrefix(entry.Name, base+"fixtures/") || !strings.HasSuffix(entry.Name, ".out") {
				continue
			}
			stem := strings.TrimSuffix(path.Base(entry.Name), ".out")
			prefix, _, automatic := strings.Cut(stem, "--")
			match := automatic && prefix == p.Name
			if !automatic {
				for _, alias := range map[string][]string{
					"rpm_qi": {"rpm-qi", "rpm-qai"}, "proc": {"proc-pid-", "net_netstat-"}, "ping": {"ping6-"}, "findmnt": {"findmnt-"}, "ldd": {"ldd-"}, "amixer": {"amixer-"}, "dpkg_l": {"dpkg-l"}, "systeminfo": {"systeminfo"}, "net_user": {"net_user."}, "ipconfig": {"ipconfig"}, "wg_show": {"wg_show"},
				}[p.Name] {
					if strings.HasPrefix(stem, alias) {
						match = true
					}
				}
			}
			if match {
				paths = append(paths, strings.TrimPrefix(entry.Name, base))
			}
		}
		for _, path := range paths {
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
			claimed[path] = true
			rawCases = append(rawCases, [2]string{p.Name, path})
			discovered++
			t.Run(name+"/"+path, func(t *testing.T) {
				checked++
				var opts []jc.Option
				// amixer uses the unsuffixed JSON for raw mode.
				if name == "amixer" {
					t.Run("processed", func(t *testing.T) {
						want, e := fs.ReadFile(z, base+strings.TrimSuffix(path, ".out")+"-processed.json")
						if e != nil {
							t.Fatal(e)
						}
						r, e := jc.Parse(name, input)
						if e != nil {
							t.Fatal(e)
						}
						got, e := json.Marshal(r.Data)
						if e != nil {
							t.Fatal(e)
						}
						if !reflect.DeepEqual(decode(t, got), decode(t, want)) {
							t.Error(difference(decode(t, got), decode(t, want)))
						}
					})
					opts = append(opts, jc.WithRaw(true))
				}
				// These captures use Pacific wall time. Apply the historical
				// DST offset without changing the host timezone.
				switch name {
				case "systeminfo", "lpstat", "pacman", "conntrack", "rpm-qi", "upower", "ipconfig", "mdadm", "vmstat", "ls", "git-log", "dig", "last", "stat", "rsync", "dir", "who", "date", "syslog", "cef", "certbot", "tune2fs", "mbox", "timedatectl":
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
	if os.Getenv("JC_REFERENCE_PYTHON") != "" {
		t.Run("raw", func(t *testing.T) { compareBuffered(t, file, z, base, rawCases, true) })
	}
	t.Logf("matched %d of %d upstream pairs screened", matched, checked)
	if len(claimed) != 1265 {
		t.Errorf("expected 1265 distinct input paths, got %d", len(claimed))
	}
	if discovered != 1273 {
		t.Fatalf("jc %s: discovered %d fixture pairs, want 1273", jc.ReferenceVersion, discovered)
	}
}
