package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestRecoveryContinues(t *testing.T) {
	var out, diag strings.Builder
	args := []string{"-qqM", "--ls-s"}
	if status := run(args, strings.NewReader("bad\n-rw-r--r-- 1 user group 32 Jan 12 12:23 file\n"), &out, &diag); status != 0 || diag.Len() != 0 {
		t.Fatal(status, diag.String())
	}
	dec := json.NewDecoder(strings.NewReader(out.String()))
	for _, ok := range []bool{false, true} {
		var row struct {
			Meta struct {
				Success             bool
				Parser, Line, Error string
			} `json:"_jc_meta"`
		}
		if err := dec.Decode(&row); err != nil || row.Meta.Parser != "ls-s" || row.Meta.Success != ok || !ok && (row.Meta.Line != "bad" || row.Meta.Error == "") {
			t.Fatal(err, out.String())
		}
	}
	if dec.More() {
		t.Fatal(out.String())
	}
}

func TestProcPaths(t *testing.T) {
	for _, p := range []string{"/proc/../etc/passwd", "/proc/self/../../etc", "/proc//uptime", "/proc/..\\file", "/tmp/file"} {
		if _, err := readProc([]string{"/proc/uptime", p}); err == nil || !strings.Contains(err.Error(), "not a /proc file") {
			t.Fatal(p, err)
		}
	}
}

func TestTextOutput(t *testing.T) {
	var out, diag strings.Builder
	if run([]string{"--env", "-r"}, strings.NewReader("A=\xff\u007f\u009bπ\n"), &out, &diag) != 0 || !strings.Contains(out.String(), `\\xff\u007f\u009bπ`) {
		t.Fatal(out.String(), diag.String())
	}
}

// Compare decoded documents and process status. The version, formatting,
// timestamp and program name are specific to the implementation.
func TestReferenceOptions(t *testing.T) {
	py := os.Getenv("JC_REFERENCE_PYTHON")
	if py == "" {
		t.Skip("requires jc 1.27.0")
	}
	cases := [][2]string{
		{"--clf", "bad\n"}, {"--syslog", "bad\n"}, {"--syslog-bsd", "bad\n"}, {"--cef", "bad\n"},
		{"--proc-pid-stat -q", "bad\n"}, {"--toml -q", "bad\n"}, {"--yaml -q", "x: [1,\n"}, {"--xml -q", "bad\n"}, {"--proc-uptime -q", "bad\n"}, {"--x509-cert -q", "bad\n"},
		{"--uname", "bad\n"}, {"unknown-command", ""}, {"--ls-s", "bad\n"}, {"--syslog-s", "bad\n"}, {"--proc -q", "bad\n"}, {"", "A=x\n"}, {"--env extra", "A=x\n"}, {"--unknown --other", "x\n"},
		{"--raw --monochrome --pretty --env", "A=x\n"}, {"--env --meta-out --raw", "_jc_meta=text\n"},
		{"--env -r -2:-1", "A=1\nB=2\nC=3\n"}, {"--env :0", "A=1\n"},
		{"--env -qu", "A=foo\n"}, {"--env -d", "A=x\n"}, {"--env -dd", "A=x\n"},
		{"--env --csv", "A=1\n"}, {"--env -z", "A=1\n"},
		{"--semver --slurp", "1.2.3\r\n1.3.0\n"},
		{"--semver -sM", ""}, {"--env -rM", "A=abc\n"},
		{"--csv-ih-s -qqM", "x\ny\n"},
		{"--csv-s -q", "a,b\n1,2\n"}, {"--csv-s -qq", "a,b\n1,2\n"},
		{"--ls-s -q", "bad\n"}, {"--syslog-s --quiet", "bad\n"},
		{"-rm --env", "KEY=π\n"}, {"--env -pm 1:2", "A=x\nB=y\n"}, {"--env -1:", "A=x\nB=y\n"},
		{"-sM --semver", " 1.2.3 \r\n2.3.4\n"}, {"-M --env", ""}, {"--proc_uptime", "1.25 2.50\n"},
		{"--toml", "a=[inf,nan,-inf]\n"}, {"--yaml", "a: .inf\n"}, {"--ping-s -q", "bad\n"}, {"--env -s", "A=x\n"},
		{"--unknown", ""}, {"--ls-s -qq", "bad\n-rw-r--r-- 1 user group 32 Jan 12 12:23 file\n"},
	}
	for _, p := range catalog {
		if p.Streaming {
			for _, flag := range []string{"", " -q", " -qq"} {
				cases = append(cases, [2]string{p.Argument + flag, "bad\n"})
			}
		}
	}
	for _, tc := range cases {
		t.Run(tc[0], func(t *testing.T) {
			args := strings.Fields(tc[0])
			cmd := exec.CommandContext(t.Context(), py, append([]string{"-B", "-m", "jc"}, args...)...)
			cmd.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8")
			cmd.Stdin = strings.NewReader(tc[1])
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			want, err := cmd.Output()
			if err != nil && cmd.ProcessState == nil {
				t.Fatal(err)
			}
			var out, diag bytes.Buffer
			code := run(args, strings.NewReader(tc[1]), &out, &diag)
			normalize := func(s string) string {
				return strings.ReplaceAll(strings.Join(strings.Fields(strings.ReplaceAll(s, "go-jc", "jc")), " "), "non- streaming", "non-streaming")
			}
			if normalize(diag.String()) != normalize(stderr.String()) {
				t.Errorf("diagnostic %q want %q", normalize(diag.String()), normalize(stderr.String()))
			}
			if code != cmd.ProcessState.ExitCode() || !reflect.DeepEqual(documents(t, out.Bytes()), documents(t, want)) {
				t.Errorf("got status %d %s %s; want %d %s", code, out.Bytes(), diag.Bytes(), cmd.ProcessState.ExitCode(), want)
			}
		})
	}
}
func documents(t *testing.T, b []byte) []any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var clean func(any)
	clean = func(v any) {
		switch x := v.(type) {
		case []any:
			for _, e := range x {
				clean(e)
			}
		case map[string]any:
			if m, ok := x["_jc_meta"].(map[string]any); ok {
				delete(m, "timestamp")
			}
			for _, e := range x {
				clean(e)
			}
		}
	}
	var docs []any
	for d.More() {
		var v any
		if err := d.Decode(&v); err != nil {
			t.Fatal(err, string(b))
		}
		clean(v)
		docs = append(docs, v)
	}
	return docs
}
func TestProcText(t *testing.T) {
	rows, err := procRows([]string{"/proc/cmdline", "/proc/uptime"}, [][]byte{[]byte("BOOT_IMAGE=abc\xff"), []byte("1.20 3.40")}, nil)
	if err != nil || rows[0].(map[string]any)["BOOT_IMAGE"] != "abc\\xff" {
		t.Fatal(rows, err)
	}
}
func TestDiagnosticControls(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	var out strings.Builder
	diagnostic(&out, "Warning", "bad\x1b[2J\u009b"+strings.Repeat("x", 4500))
	for _, line := range strings.Split(out.String(), "\n") {
		if len(line) > 40 || strings.ContainsAny(line, "\x1b\u009b") {
			t.Fatal(line)
		}
	}
	if !strings.Contains(out.String(), "characters)") {
		t.Fatal("missing original size")
	}
}
