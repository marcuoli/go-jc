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
		"mbox":    "From sender@example.org Sat Jan  1 00:00:00 2022\nFrom: sender@example.org\nTo: user@example.org\nSubject: Example\n\nHello\n",
		"git-log": "commit 0123456789abcdef0123456789abcdef01234567\nAuthor: User <user@example.org>\nDate:   Tue Jan 2 12:00:00 2024 +0000\n\n    Example\n",
		"cef":     "CEF:0|Example|Product|1.0|123|Example event|5|src=192.0.2.1 dst=192.0.2.2\n", "kconfig": "[General]\nFoo=true\nBar=1\n",
		"systemctl-ls": "LISTEN UNIT ACTIVATES\n/run/example.sock example.socket example.service\n\n1 sockets listed.\n",
		"jobs":         "[1]+  Running                 sleep 100 &\n", "typeset": "declare -x EXAMPLE=\"test\"\n", "brew-search": "==> Formulae\nalpha\nbeta\n",
		"upsc": "battery.charge: 100\nups.status: OL\n", "rpm-qi": "Name        : test\nVersion     : 1.0\nRelease     : 1.el9\nArchitecture: x86_64\n",
		"systemctl-lj": "JOB UNIT TYPE STATE\n123 a.service start running\n\n1 jobs listed.\n", "systemctl-luf": "UNIT FILE STATE PRESET\na.service enabled enabled\n\n1 unit files listed.\n",
		"asciitable": "NAME   VALUE\nfoo    123\nbar    no\n", "asciitable-m": "+------+-------+\n| Name | Value |\n+------+-------+\n| foo  | 1     |\n+------+-------+\n",
		"ntpq":       "     remote           refid      st t when poll reach   delay   offset  jitter\n==============================================================================\n*192.0.2.5       .GPS.            1 u   12   64  377    0.123    0.004   0.100\n",
		"traceroute": "traceroute to example.test (192.0.2.1), 30 hops max, 60 byte packets\n 1  router (192.0.2.2)  1.123 ms  1.234 ms  1.345 ms\n",
		"ip-route":   "default via 192.0.2.1 dev eth0 proto dhcp metric 100\n192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10\n",
		"crontab":    "0 2 * * * /bin/true\n", "crontab-u": "MAILTO=admin\n@daily root /bin/true\n0 0 * * * root date\n",
		"pip-show": "Name: test\nVersion: 1.0\nRequires: a, b\n", "apt-cache-show": "Package: example\nVersion: 1.0\nArchitecture: amd64\n",
		"find": "./dir\n./dir/a.txt\n", "m3u": "#EXTM3U\n#EXTINF:10,Song\ntrack.mp3\n", "os-prober": "/dev/sda1:Ubuntu 22.04:Ubuntu:linux\n",
		"ssh-conf": "Host db db2\n User oracle\n IdentityFile /test\n", "sshd-conf": "ListenAddress 0.0.0.0\nPort 22\nPort 2222\nAllowUsers user1 user2\n", "timestamp": "1704067200",
		"shadow": "test:!:19000:0:99999:7:::\n", "gshadow": "group:!::a,b\n", "known-hosts": "example.test ssh-ed25519 AAAA comment\n", "authorized-keys": "ssh-ed25519 AAAA person\n", "pgpass": "host:5432:db:owner:sample\n",
		"http-headers": "Content-Type: text/plain\nContent-Length: 12\n", "curl-head": "HTTP/1.1 200 OK\nContent-Type: text/plain\n\n", "history": "  45  echo test\n", "git-ls-remote": "0123456789abcdef0123456789abcdef01234567\trefs/heads/main\n", "pip-list": "Package Version\n------- -------\nexample 1.0\n", "jar-manifest": "Manifest-Version: 1.0\nMain-Class: Example\n",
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
	for _, name := range []string{"csv", "csv-ih", "tsv", "tsv-ih", "syslog", "syslog-bsd", "clf", "cef", "git-log", "mbox", "traceroute"} {
		samples[name+"-s"] = samples[name]
	}
	// The reference stream reader requires two lines to detect line endings.
	samples["tsv-ih-s"] += "c\td\n"
	t.Logf("Comparing %d captures in two modes", len(samples))
	const script = `import sys,jc,json,importlib.metadata
assert importlib.metadata.version('jc')=='1.27.0'
samples=json.load(sys.stdin)
def parse(name,text,raw):
    parser=name.replace('-','_')
    if name.endswith('-s'):
        return list(jc.parse(parser,text.splitlines(True),raw=raw,quiet=True))
    return jc.parse(parser,text,raw=raw,quiet=True)
print(json.dumps({k:[parse(k,v,r) for r in (False,True)] for k,v in samples.items()}))`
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
		if len(expected[name]) != 2 {
			t.Fatalf("missing reference data for %s", name)
		}
		for mode, want := range expected[name] {
			var r jc.Result
			var err error
			if strings.HasSuffix(name, "-s") {
				rows := []any{}
				err = jc.Stream(t.Context(), name, strings.NewReader(s), func(record jc.Record) error { rows = append(rows, record.Data); return nil }, jc.WithRaw(mode == 1))
				r.Data = rows
			} else {
				r, err = jc.Parse(name, []byte(s), jc.WithRaw(mode == 1))
			}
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
