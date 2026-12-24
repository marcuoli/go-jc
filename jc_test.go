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
	if len(missing) != 0 {
		t.Fail()
	}
}

// Enable only with an isolated reference installation. No customer data or
// host commands are collected. Each sample runs in both output modes.
func TestReference(t *testing.T) {
	python := os.Getenv("JC_REFERENCE_PYTHON")
	samples := map[string]string{
		"acpi":                "Battery 0: Discharging, 81%, 02:30:00 remaining\n",
		"ansible-list-tags":   "playbook: test.yml\n  play #1 (all): all TAGS: []\n      TASK TAGS: [web, test]\n",
		"apachectl":           "VirtualHost configuration:\n*:80                   example.org (/etc/httpd/example.conf:1)\nServerRoot: \"/etc/httpd\"\nMain DocumentRoot: \"/var/www/html\"\nDefine: DUMP_VHOSTS\n",
		"apt-get-sqq":         "Inst foo (1.0 example [amd64])\nConf foo (1.0 example [amd64])\n",
		"cbt":                 "----------------------------------------\nrow1\n  family:column                            @ 2024/01/02-12:00:00.000000\n    \"value\"\n",
		"certbot":             "Found the following certs:\n  Certificate Name: example.org\n    Domains: example.org www.example.org\n    Expiry Date: 2024-01-01 00:00:00+00:00 (INVALID: EXPIRED)\n    Certificate Path: /example.pem\n    Private Key Path: /example.key\n",
		"conntrack":           "tcp      6 431999 ESTABLISHED src=192.0.2.1 dst=192.0.2.2 sport=1234 dport=443 src=192.0.2.2 dst=192.0.2.1 sport=443 dport=1234 [ASSURED] mark=0 use=1\n",
		"finger":              "Login     Name       Tty      Idle  Login Time   Office     Office Phone\nexample   Test User  pts/0      1   Jan  2 12:00 (host)\n",
		"iftop":               "Listening on eth0\n   # Host name (port/service if enabled)            last 2s   last 10s   last 40s cumulative\n--------------------------------------------------------------------------------------------\n   1 192.0.2.1                 =>  1.00Kb  2.00Kb  3.00Kb  4.00KB\n     192.0.2.2                 <=  2.00Kb  3.00Kb  4.00Kb  5.00KB\n--------------------------------------------------------------------------------------------\nTotal send rate:                1.00Kb 2.00Kb 3.00Kb\nTotal receive rate:             2.00Kb 3.00Kb 4.00Kb\nTotal send and receive rate:    3.00Kb 5.00Kb 7.00Kb\nPeak rate (sent/received/total): 1.00Kb 2.00Kb 3.00Kb\nCumulative (sent/received/total): 4.00KB 5.00KB 9.00KB\n============================================================================================\n",
		"ip-address":          "192.0.2.1/24",
		"iptables":            "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\nACCEPT     tcp  --  0.0.0.0/0            0.0.0.0/0            tcp dpt:22\n",
		"iw-scan":             "BSS 00:11:22:33:44:55(on wlan0)\n\tfreq: 2437\n\tsignal: -60.00 dBm\n\tSSID: example\n",
		"iwconfig":            "wlan0     IEEE 802.11  ESSID:\"example\"\n          Mode:Managed  Frequency:2.437 GHz  Access Point: 00:11:22:33:44:55\n          Link Quality=50/70  Signal level=-60 dBm\n\n",
		"nftables":            "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\ttcp dport 22 accept\n\t}\n}\n",
		"openvpn":             "OpenVPN CLIENT LIST\nUpdated,Tue Jan  2 12:00:00 2024\nCommon Name,Real Address,Bytes Received,Bytes Sent,Connected Since\nexample,192.0.2.1:1194,100,200,Tue Jan  2 11:00:00 2024\nROUTING TABLE\nVirtual Address,Common Name,Real Address,Last Ref\n10.0.0.1,example,192.0.2.1:1194,Tue Jan  2 12:00:00 2024\nGLOBAL STATS\nMax bcast/mcast queue length,0\nEND\n",
		"prometheus":          "# HELP x Count\n# TYPE x counter\nx{job=\"example\"} 42\n",
		"route-print":         "IPv4 Route Table\n===========================================================================\nActive Routes:\nNetwork Destination        Netmask          Gateway       Interface  Metric\n          0.0.0.0          0.0.0.0        192.0.2.1       192.0.2.10     25\n===========================================================================\nPersistent Routes:\n  None\n",
		"systemextensionsctl": "1 extension(s)\n--- com.apple.system_extension.network_extension\nenabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n*\t*\tEXAMPLEID\tcom.example.test (1.0/1)\tExample Extension\t[activated enabled]\n",
		"ufw":                 "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n",
		"ufw-appinfo":         "Profile: OpenSSH\nTitle: Secure shell server\nDescription: Server\n\nPort:\n  22/tcp\n",
		"veracrypt":           "1: /example.hc /dev/mapper/veracrypt1 /mnt/example\n",
		"wg-show":             "wg0\t(hidden)\texample\t51820\toff\nwg0\tpeer1\t(none)\t192.0.2.1:1234\t10.0.0.1/32\t0\t0\t0\toff\n",
		"plist":               "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>test</key><string>value</string></dict></plist>",
		"srt":                 "1\n00:00:01,100 --> 00:00:02,000\nHello\nworld\n",
		"time":                "real 1.23\nuser 0.50\nsys 0.10\n",
		"pacman":              "Name            : example\nVersion         : 1.2.3-1\nDescription     : Example package\nArchitecture    : x86_64\n",
		"update-alt-gs":       "editor        auto     /usr/bin/vim\n",
		"update-alt-q":        "Name: editor\nLink: /usr/bin/editor\nStatus: auto\nBest: /usr/bin/vim\nValue: /usr/bin/vim\n\nAlternative: /usr/bin/vim\nPriority: 50\n",
		"needrestart":         "NEEDRESTART-VER: 3.6\nNEEDRESTART-KCUR: 6.1.0\nNEEDRESTART-KSTA: 1\nNEEDRESTART-SVC: ssh.service\n",
		"nsd-control":         "server0.queries=10\nnum.queries=20\n",
		"postconf":            "smtp      inet  n       -       y       -       -       smtpd\n",
		"php-fpm":             "[01-Jan-2024 00:00:00] NOTICE: [global]\n[01-Jan-2024 00:00:00] NOTICE: \tpid = /run/php.pid\n",
		"dpkg-l":              "Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n||/ Name      Version      Architecture Description\n+++-=========-============-============-========================\nii  example   1.2.3-1      amd64        Example package\n",
		"net-localgroup":      "Alias name     Administrators\nComment        Admin users\n\nMembers\n\n-------------------------------------------------------------------------------\nAdministrator\nUser\nThe command completed successfully.\n",
		"net-user":            "User name                    sample\nFull Name                    Test User\nAccount active               Yes\nThe command completed successfully.\n",
		"zpool-iostat":        "              capacity     operations     bandwidth\npool        alloc   free   read  write   read  write\n----------  -----  -----  -----  -----  -----  -----\ntank        1.00G  9.00G      1      2  1.00K  2.00K\n",
		"zpool-status":        "  pool: tank\n state: ONLINE\nconfig:\n\n        NAME        STATE     READ WRITE CKSUM\n        tank        ONLINE       0     0     0\n          sda       ONLINE       0     0     0\n\nerrors: No known data errors\n",
		"ics":                 "BEGIN:VCALENDAR\nVERSION:2.0\nBEGIN:VEVENT\nSUMMARY:Example\nEND:VEVENT\nEND:VCALENDAR\n",
		"mdadm":               "Personalities : [raid1]\nmd0 : active raid1 sdb1[1] sda1[0]\n      100 blocks super 1.2 [2/2] [UU]\n\nunused devices: <none>\n",
		"hash":                "hits    command\n   1    /usr/bin/ls\n", "git-diff": "M\tfile.txt\nR100\told\tnew\nA\tfile.go\n",
		"url": "https://example.org:80/a/b.txt?q=one#two", "datetime-iso": "2024-01-02T12:34:56Z", "jwt": "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
		"pkg-index-apk": "P:foo\nV:1\nI:123\nS:456\nD:libc libfoo\nL:MIT\nU:https://example.org\n", "pkg-index-deb": "Package: example\nVersion: 1.2\nArchitecture: amd64\n\n",
		"pci-ids": "1234  Example\n\tabcd  Test\n", "netrc": "machine example.test login guest password sample\n", "dir": " Directory of C:\\Example\n\n01/02/2024  12:00 PM             1,234 file.txt\n",
		"dmidecode": "# dmidecode 3.4\nGetting SMBIOS data from sysfs.\nSMBIOS 3.0 present.\n\nHandle 0x0001, DMI type 1, 27 bytes\nSystem Information\n\tManufacturer: Example\n\tProduct Name: Test\n\n",
		"top-s":     "top - 12:00:00 up 1 day,  1:23,  1 user,  load average: 0.10, 0.20, 0.30\nTasks: 10 total, 1 running, 9 sleeping, 0 stopped, 0 zombie\n%Cpu(s):  1.2 us,  2.1 sy,  0.1 ni, 96.1 id,  0.2 wa,  0.1 hi,  0.1 si,  0.1 st\nMiB Mem :   1234.1 total,    300.1 free,    500.1 used,    433.9 buff/cache\nMiB Swap:    512.1 total,    512.1 free,      0.1 used.    600.1 avail Mem\n\n    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n      1 root      20   0     100     50     10 S   0.1   0.2   0:01.12 init\n",
		"ping-s":    "PING example.test (192.0.2.1) 56(84) bytes of data.\n64 bytes from example.test (192.0.2.1): icmp_seq=1 ttl=64 time=0.042 ms\n\n--- example.test ping statistics ---\n1 packets transmitted, 1 received, 0% packet loss, time 0ms\nrtt min/avg/max/mdev = 0.042/0.042/0.042/0.000 ms\n",
		"stat-s":    "  File: example\n  Size: 2 Blocks: 8 IO Block: 4096 regular file\nDevice: 803h/2051d Inode: 123 Links: 1\nAccess: (0644/-rw-r--r--)  Uid: ( 1000/    user)   Gid: ( 1000/   group)\nAccess: 2024-01-01 12:00:00.000000000 +0000\nModify: 2024-01-01 12:00:00.000000000 +0000\nChange: 2024-01-01 12:00:00.000000000 +0000\n Birth: -\n",
		"rsync-s":   "sending incremental file list\nfile.txt\n\nsent 100 bytes  received 20 bytes  240.00 bytes/sec\ntotal size is 42  speedup is 0.35\n",
		"nfsiostat": "db:/vol mounted on /mnt:\n\n           ops/s       rpc bklog\n           10.10            0.10\nread:              ops/s            kB/s           kB/op         retrans    avg RTT (ms)    avg exe (ms)\n                  1.10             2.10            3.10        0 (0.0%)          4.10            5.10\n\n",
		"vmstat":    "procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n 1  0      0   1024    100    500    0    0    12    13  100  200  1  2 97  0  0\n",
		"iostat":    "Linux 6.1.0 (db1)  01/02/2024  _x86_64_ (4 CPU)\n\navg-cpu:  %user   %nice %system %iowait  %steal   %idle\n           1.10    0.10    2.10    0.10    0.10   96.50\n\nDevice tps kB_read/s kB_wrtn/s kB_read kB_wrtn\nsda 2.50 10.20 20.10 1000 2000\n\n",
		"mpstat":    "Linux 6.1.0 (db1)  01/02/2024  _x86_64_ (4 CPU)\n\n12:00:00 CPU %usr %nice %sys %iowait %irq %soft %steal %guest %gnice %idle\n12:00:01 all 1.10 0.10 2.10 0.10 0.10 0.10 0.10 0.10 0.10 96.10\n",
		"pidstat":   "# Time UID PID %usr %system %guest %wait %CPU CPU Command\n1700000000 1000 23 1.10 2.10 0.10 0.10 3.20 1 test\n",
		"ls-s":      "-rw-r--r-- 1 user group 42 Jan  2  2024 file.txt\n",
		"mbox":      "From sender@example.org Sat Jan  1 00:00:00 2022\nFrom: sender@example.org\nTo: user@example.org\nSubject: Example\n\nHello\n",
		"git-log":   "commit 0123456789abcdef0123456789abcdef01234567\nAuthor: User <user@example.org>\nDate:   Tue Jan 2 12:00:00 2024 +0000\n\n    Example\n",
		"cef":       "CEF:0|Example|Product|1.0|123|Example event|5|src=192.0.2.1 dst=192.0.2.2\n", "kconfig": "[General]\nFoo=true\nBar=1\n",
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
	for _, name := range []string{"csv", "csv-ih", "tsv", "tsv-ih", "syslog", "syslog-bsd", "clf", "cef", "git-log", "mbox", "traceroute", "vmstat", "iostat", "mpstat", "pidstat"} {
		samples[name+"-s"] = samples[name]
	}
	// The reference stream reader requires two lines to detect line endings.
	samples["nfsiostat-s"] = samples["nfsiostat"]
	for _, name := range []string{"csv", "csv-ih", "tsv", "tsv-ih"} {
		extra := "3\n4,5,6\n"
		if strings.HasPrefix(name, "tsv") {
			extra = strings.ReplaceAll(extra, ",", "\t")
		}
		samples[name] += extra
		samples[name+"-s"] += extra
	}
	fixtures, err := os.ReadFile("testdata/commands.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(fixtures, &samples); err != nil {
		t.Fatal(err)
	}
	for name, data := range certificates(t) {
		samples[name] = data
	}
	t.Logf("Comparing %d captures in two modes", len(samples))
	catalog, err := os.ReadFile("docs/parsers.txt")
	if err != nil {
		t.Fatal(err)
	}
	for _, parser := range strings.Fields(string(catalog)) {
		if samples[parser] == "" {
			t.Fatalf("missing fixture for %s", parser)
		}
	}
	const script = `import sys,jc,json,importlib.metadata
assert importlib.metadata.version('jc')=='1.27.0'
samples=json.load(sys.stdin.buffer)
def parse(name,text,raw):
    parser=name.replace('-','_')
    if name.startswith('x509-'):
        text=text.encode()
    if name.endswith('-s'):
        return list(jc.parse(parser,text.splitlines(True),raw=raw,quiet=True))
    return jc.parse(parser,text,raw=raw,quiet=True)
print(json.dumps({k:[parse(k,v,r) for r in (False,True)] for k,v in samples.items()}))`
	var expected map[string][]json.RawMessage
	if python != "" {
		input, _ := json.Marshal(samples)
		cmd := exec.CommandContext(t.Context(), python, "-B", "-c", script)
		cmd.Stdin = bytes.NewReader(input)
		cmd.Stderr = os.Stderr
		b, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if err = json.Unmarshal(b, &expected); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("SDK smoke checks only. Set JC_REFERENCE_PYTHON for comparisons")
		expected = make(map[string][]json.RawMessage)
		for name := range samples {
			expected[name] = make([]json.RawMessage, 2)
		}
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
			if err != nil || e != nil || want != nil && !reflect.DeepEqual(decode(t, got), decode(t, want)) {
				t.Errorf("%s mode %d got %s (%v), want %s", name, mode, got, err, want)
			}
			if exe := os.Getenv("JC_REFERENCE_CLI"); exe != "" {
				args := []string{"--" + name}
				if mode == 1 {
					args = append(args, "-r")
				}
				cmd := exec.CommandContext(t.Context(), exe, args...)
				cmd.Stdin = strings.NewReader(s)
				cmd.Stderr = os.Stderr
				output, err := cmd.Output()
				if err != nil {
					t.Errorf("CLI %s: %v", name, err)
					continue
				}
				if strings.HasSuffix(name, "-s") {
					output = append(append([]byte("["), bytes.ReplaceAll(bytes.TrimSpace(output), []byte("\n"), []byte(","))...), ']')
				}
				if !json.Valid(output) || !reflect.DeepEqual(decode(t, output), decode(t, got)) {
					t.Errorf("CLI %s mode %d diverges from SDK", name, mode)
				}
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
