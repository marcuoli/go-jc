package jc_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	jc "github.com/marcuoli/go-jc"
)

const disk = "Filesystem      Size  Used Avail Use% Mounted on\ntmpfs            13G    2G   11G  16% /run\n"
const service = "DB,DB2=(DESCRIPTION=(CONNECT_TIMEOUT=3)(ADDRESS=(PROTOCOL=TCP)(HOST=db)(PORT=1521)))\nIFILE=/example.ora\n"

func TestArchive(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"tnsnames", service, "\"port_int\":1521"},
		{"df", disk, "\"size\":13958643712"},
		{"env", "A=x=y\n", "\"value\":\"x=y\""},
		{"free", "total used free\nMem: 100 70 30\n", "\"total\":100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := jc.ParseReader(t.Context(), tc.name, strings.NewReader(tc.input))
			b, e := json.Marshal(r.Data)
			if err != nil || e != nil || !strings.Contains(string(b), tc.want) {
				t.Fatalf("%s %v %v", b, err, e)
			}
		})
	}
}
func TestLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := jc.ParseReader(ctx, "env", strings.NewReader("A=B")); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := jc.Parse("env", []byte("A=B"), jc.WithMaxBytes(2)); err == nil {
		t.Fatal("accepted oversized input")
	}
	if r, err := jc.Parse("no-such-parser", nil); err == nil || r.State != jc.Unsupported {
		t.Fatalf("%+v %v", r, err)
	}
}
func TestStream(t *testing.T) {
	stop := errors.New("consumer stopped")
	err := jc.Stream(t.Context(), "csv-s", strings.NewReader("a,b\n1,\"two\nlines\"\n3,4\n"), func(r jc.Record) error {
		if r.Data.(map[string]any)["b"] != "two\nlines" {
			t.Fatal(r)
		}
		return stop
	})
	if !errors.Is(err, stop) {
		t.Fatal(err)
	}
}
func TestInventory(t *testing.T) {
	b, err := os.ReadFile("docs/parsers.txt")
	if err != nil {
		t.Fatal(err)
	}
	reference := strings.Fields(string(b))
	names, err := jc.Parsers()
	if err != nil || len(reference) != 208 {
		t.Fatal(len(reference), err)
	}
	var missing []string
	for _, n := range reference {
		if !slices.Contains(names, n) {
			missing = append(missing, n)
		}
	}
	t.Logf("%d registered, %d of 208 reference names absent: %v", len(names), len(missing), missing)
}

// Enable only with an isolated reference installation. No customer data or
// host commands are collected. Each sample runs in both output modes.
func TestReference(t *testing.T) {
	python := os.Getenv("JC_REFERENCE_PYTHON")
	if python == "" {
		t.Skip("set JC_REFERENCE_PYTHON for differential testing")
	}
	samples := map[string]string{
		"syslog":     "<34>1 2003-10-11T22:14:15.003Z mymachine su 123 ID47 - hello\n",
		"syslog-bsd": "<34>Oct 11 22:14:15 host sshd: message\nbad line\n",
		"clf":        "127.0.0.1 - test [10/Oct/2000:13:55:36 -0700] \"GET / HTTP/1.0\" 200 42\n",
		"fstab":      "UUID=x / ext4 defaults,noatime 0 1\n", "resolve-conf": "nameserver 10.0.0.1\nsearch example.org local\n", "mount": "/dev/sda on / type ext4 (rw,relatime)\n",
		"hashsum": "d41d8cd98f00b204e9800998ecf8427e  file\n", "ini": "[foo]\na=1\nb=true\n", "ini-dup": "[foo]\na=1\na=2\n", "kv-dup": "a=1\na=2\n",
		"xml": "<a attr=\"1\"><b>text</b></a>", "yaml": "x: 1\ny: false\n", "toml": "x = 1", "lsb-release": "Distributor ID:\tOracle\nRelease:\t9\n",
		"semver": "1.2.3-beta.1+build", "email-address": "user@example.org", "path": "/a/b/c.txt", "path-list": "/a:/b",
		"df": disk, "tnsnames": service, "env": "A=x=y\nB=25\n", "hosts": "127.0.0.1 localhost host # test\n",
		"os-release": "ID=ol\nVERSION_ID=\"9.3\"\n", "sysctl": "a.b = 12\n", "kv": "a=1\nb=true\n",
		"passwd": "root:x:0:0:root:/root:/bin/sh\n", "group": "dev:x:123:a,b\nroot:x:0:\n",
		"csv": "A,B\n1,2\n", "csv-ih": "a,b\n1,2\n", "tsv": "x\ty\n1\t2\n", "tsv-ih": "a\tb\n",
		"free": "               total        used        free      shared  buff/cache   available\nMem:            1000         600         100          10         300         390\nSwap:            100           0         100\n",
	}
	const script = `import sys,jc,json,importlib.metadata
assert importlib.metadata.version('jc')=='1.27.0'
samples=json.load(sys.stdin)
print(json.dumps({k:[jc.parse(k.replace('-','_'),v,raw=r,quiet=True) for r in (False,True)] for k,v in samples.items()}))`
	input, _ := json.Marshal(samples)
	cmd := exec.CommandContext(t.Context(), python, "-B", "-c", script)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string][]json.RawMessage
	if err = json.Unmarshal(b, &expected); err != nil {
		t.Fatal(err)
	}
	for name, s := range samples {
		for mode, want := range expected[name] {
			r, err := jc.Parse(name, []byte(s), jc.WithRaw(mode == 1))
			got, e := json.Marshal(r.Data)
			if err != nil || e != nil || !reflect.DeepEqual(decode(t, got), decode(t, want)) {
				t.Errorf("%s mode %d got %s (%v), want %s", name, mode, got, err, want)
			}
		}
	}
}
func decode(t *testing.T, b []byte) any {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}
func FuzzTNS(f *testing.F) {
	f.Add(service)
	f.Fuzz(func(t *testing.T, s string) { _, _ = jc.Parse("tnsnames", []byte(s)) })
}
func BenchmarkArchive(b *testing.B) {
	for b.Loop() {
		if _, err := jc.Parse("tnsnames", []byte(service)); err != nil {
			b.Fatal(err)
		}
	}
}
