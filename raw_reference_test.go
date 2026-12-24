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

// Compare both JSON values and input rejection. The optional Python
// process reads the archive independently and emits one result per case.
func compareBuffered(t *testing.T, file string, z fs.FS, base string, cases [][2]string, raw bool) {
	const script = `import jc, zipfile, json, sys
if jc.__version__ != sys.argv[3]:
    raise RuntimeError("wrong reference version")
raw, cases = json.load(sys.stdin.buffer)
with zipfile.ZipFile(sys.argv[1]) as archive:
    for name, path in cases:
        data = archive.read(sys.argv[2] + path)
        if not (name.startswith('x509_') or name == 'plist'):
            data = data.decode('utf-8', 'backslashreplace').replace('\r\n', '\n')
        try:
            value = jc.parse(name, data, raw=raw, quiet=True)
        except Exception as error:
            if name.startswith('x509_') and isinstance(error, ValueError):
                print(json.dumps([False, str(error)[:100]]))
                continue
            if type(error).__name__ != 'ParseError' and not (
                name == 'xrandr' and type(error) is Exception and (
                    str(error) == 'There should be an identifiable screen' or
                    str(error).startswith('Line could not be categorized:')
                )
            ):
                raise
            print(json.dumps([False, str(error)[:100]]))
            continue
        try:
            print(json.dumps([True, value], allow_nan=False))
        except TypeError as error:
            # YAML permits collection keys that cannot be represented in JSON.
            if name != 'yaml' or 'keys must be' not in str(error):
                raise
            print(json.dumps([False, 'Non-JSON YAML key']))`
	b, err := json.Marshal([]any{raw, cases})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Getenv("JC_REFERENCE_PYTHON"), "-B", "-c", script, file, base, jc.ReferenceVersion)
	cmd.Stdin = bytes.NewReader(b)
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			pipe.Close()
			cmd.Wait()
		}
	}()
	dec := json.NewDecoder(pipe)
	rejected := 0
	for _, pair := range cases {
		var response []json.RawMessage
		if err := dec.Decode(&response); err != nil || len(response) != 2 {
			t.Fatal(pair, err)
		}
		name := strings.ReplaceAll(pair[0], "_", "-")
		t.Run(name+"/"+pair[1], func(t *testing.T) {
			data, err := fs.ReadFile(z, base+pair[1])
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(name, "x509-") && name != "plist" {
				data = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
			}
			result, err := jc.Parse(name, data, jc.WithRaw(raw))
			if string(response[0]) == "false" {
				rejected++
				if err == nil {
					t.Errorf("reference rejected: %s", response[1])
				}
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			got, err := json.Marshal(result.Data)
			if err != nil {
				t.Fatal(err)
			}
			a, b := decode(t, got), decode(t, response[1])
			if !reflect.DeepEqual(a, b) {
				t.Error(difference(a, b))
			}
		})
	}
	t.Logf("compared %d buffered inputs including %d rejections", len(cases), rejected)
	if dec.More() {
		t.Fatal("extra reference output")
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
}

func TestReferenceFormats(t *testing.T) {
	file := os.Getenv("JC_REFERENCE_ZIP")
	if file == "" || os.Getenv("JC_REFERENCE_PYTHON") == "" {
		t.Skip("set both reference variables")
	}
	z, err := zip.OpenReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	base := "jc-" + jc.ReferenceVersion + "/tests/"
	pattern := regexp.MustCompile("fixtures/[^'\"\\n]+")
	// These archive inputs have no matching reference in test_<parser>.py.
	cases := [][2]string{
		{"ntpq", "fixtures/ubuntu-18.04/ntqp-p.out"},
		{"xrandr", "fixtures/generic/xrandr_properties.out"},
	}
	for _, p := range jc.Catalog() {
		if p.Streaming || strings.HasPrefix(p.Name, "proc") {
			continue
		}
		source, err := fs.ReadFile(z, base+"test_"+p.Name+".py")
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for _, path := range pattern.FindAllString(string(source), -1) {
			if seen[path] || strings.HasSuffix(path, ".json") {
				continue
			}
			seen[path] = true
			info, err := fs.Stat(z, base+path)
			if err != nil || info.IsDir() {
				continue
			}
			if strings.HasSuffix(path, ".out") {
				if _, err := fs.Stat(z, base+strings.TrimSuffix(path, ".out")+".json"); err == nil {
					continue
				}
			}
			cases = append(cases, [2]string{p.Name, path})
		}
	}
	if len(cases) != 152 {
		t.Fatalf("expected 152 additional cases, got %d", len(cases))
	}
	for _, raw := range []bool{false, true} {
		t.Run(map[bool]string{true: "raw", false: "processed"}[raw], func(t *testing.T) { compareBuffered(t, file, z, base, cases, raw) })
	}
}
