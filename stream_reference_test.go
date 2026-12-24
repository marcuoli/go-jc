package jc_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"

	jc "github.com/marcuoli/go-jc"
)

// Streaming parsers can emit different records than their buffered counterparts.
// Use the pinned reference implementation instead of the buffered JSON goldens.
func TestReferenceStreams(t *testing.T) {
	python, file := os.Getenv("JC_REFERENCE_PYTHON"), os.Getenv("JC_REFERENCE_ZIP")
	if python == "" || file == "" {
		t.Skip("set JC_REFERENCE_PYTHON and JC_REFERENCE_ZIP")
	}
	z, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	base := "jc-" + jc.ReferenceVersion + "/tests/"
	parsers, captures := 0, 0
	pattern := regexp.MustCompile("fixtures/[^'\"\\n]+[.]out")
	for _, p := range jc.Catalog() {
		if !p.Streaming {
			continue
		}
		name := strings.TrimPrefix(p.Argument, "--")
		module := p.Name
		if strings.HasPrefix(name, "csv") || strings.HasPrefix(name, "tsv") {
			module = "csv_s"
		}
		source, err := fs.ReadFile(z, base+"test_"+module+".py")
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		paths := pattern.FindAllString(string(source), -1)
		if module == "csv_s" || module == "clf_s" {
			pattern := regexp.MustCompile("fixtures/[^'\"\\n]+[.](?:csv|tsv|log)")
			for _, file := range pattern.FindAllString(string(source), -1) {
				switch name {
				case "csv-ih-s":
					if !strings.Contains(file, "/csv_ih-") {
						continue
					}
				case "tsv-ih-s":
					if !strings.Contains(file, "/tsv_ih-") {
						continue
					}
				case "tsv-s":
					if !strings.HasSuffix(file, ".tsv") || strings.Contains(file, "/tsv_ih-") {
						continue
					}
				}
				paths = append(paths, file)
			}
		}
		if name == "mbox-s" {
			paths = nil
			for _, entry := range z.File {
				if strings.HasPrefix(entry.Name, base+"fixtures/generic/mbox--") && strings.HasSuffix(entry.Name, ".out") {
					paths = append(paths, strings.TrimPrefix(entry.Name, base))
				}
			}
		}
		if len(paths) == 0 {
			continue
		}
		// Count discovery outside t.Run so focused subtests still verify
		// the complete pinned archive inventory.
		unique := make(map[string]struct{}, len(paths))
		for _, k := range paths {
			unique[k] = struct{}{}
		}
		parsers++
		captures += len(unique)
		t.Run(name, func(t *testing.T) {
			samples := map[string]string{}
			for k := range unique {
				data, err := fs.ReadFile(z, base+k)
				if err != nil {
					t.Fatal(err)
				}
				samples[k] = strings.ReplaceAll(string(data), "\r\n", "\n")
			}
			const reference = `import sys,json,jc
assert jc.__version__=="1.27.0"
def parse(text,raw,recover):
    try:
        rows=list(jc.parse(sys.argv[1],text.splitlines(True),raw=raw,quiet=True,ignore_exceptions=recover))
        if recover:
            for i,row in enumerate(rows):
                meta=row.pop('_jc_meta',{})
                if meta.get('success') is False: rows[i]={'rejected_line':meta['line']}
        return rows
    except (jc.exceptions.ParseError, IndexError, KeyError):
        return None
print(json.dumps({k:[parse(v,r,recover) for recover in (False,True) for r in (False,True)] for k,v in json.load(sys.stdin.buffer).items()}))`
			data, err := json.Marshal(samples)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.CommandContext(t.Context(), python, "-B", "-c", reference, p.Name)
			cmd.Stdin = bytes.NewReader(data)
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			var expected map[string][]json.RawMessage
			if err = json.Unmarshal(out, &expected); err != nil {
				t.Fatal(err)
			}
			for k, s := range samples {
				if len(expected[k]) != 4 {
					t.Fatal("missing reference for", k)
				}
				for mode, w := range expected[k] {
					t.Run(k+[]string{"/processed", "/raw", "/recover", "/recover-raw"}[mode], func(t *testing.T) {
						rows := []any{}
						opts := []jc.Option{jc.WithRaw(mode%2 == 1)}
						if mode >= 2 {
							opts = append(opts, jc.WithStreamRecovery(func(line string, _ error) error {
								rows = append(rows, map[string]string{"rejected_line": strings.TrimRight(line, " \r\n\t")})
								return nil
							}))
						}
						err := jc.Stream(t.Context(), name, strings.NewReader(s), func(r jc.Record) error { rows = append(rows, r.Data); return nil }, opts...)
						if string(w) == "null" {
							if err == nil {
								t.Error("reference rejects this stream")
							}
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						b, err := json.Marshal(rows)
						if err != nil {
							t.Fatal(err)
						}
						got, want := decode(t, b), decode(t, w)
						if !reflect.DeepEqual(got, want) {
							t.Errorf("%.240s", difference(got, want))
						}
					})
				}
			}
		})
	}
	if parsers != 21 || captures != 313 {
		t.Errorf("expected 21 stream parsers and 313 captures, found %d and %d", parsers, captures)
	}
}
