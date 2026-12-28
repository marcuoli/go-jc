package jc_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	jc "github.com/marcuoli/go-jc"
)

func TestBufferedFormats(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		raw         bool
		want        string
	}{
		{"csv", "\ufeffname|city\rAda|Oslo\r", false, `[{"name":"Ada","city":"Oslo"}]`},
		{"csv", "a, \"b\"\n1, 2\n", true, `[{"a":"1","b":"2"}]`},
		{"ini", "[db]\nuser='alice'\nreadonly\n", true, `{"db":{"user":"'alice'","readonly":null}}`},
		{"ini", "[db]\nuser='alice'\nreadonly\n", false, `{"db":{"user":"alice","readonly":""}}`},
		{"toml", "when = 1970-01-01T00:00:00Z", false, `{"when":0,"when_iso":"1970-01-01T00:00:00+00:00"}`},
		{"xml", `<!DOCTYPE a [<!ATTLIST a count CDATA "1" name CDATA "default">]><a name="custom"/>`, true, `{"a":{"_count":"1","_name":"custom"}}`},
		{"plist", `<?xml version="1.0"?><plist version="1.0"><dict><key>blob</key><data>AQI=</data></dict></plist>`, false, `{"blob":"01:02"}`},
		{"ics", "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nDTSTART:20260101T000000Z\r\nSUMMARY:One\r\n two\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", false, `[{"type":"VEVENT","summary":"Onetwo","dtstart":"2026-01-01T00:00:00Z","dtstart_epoch":null,"dtstart_epoch_utc":1767225600}]`},
		{"resolve-conf", "search local.example\nsearch remote.example ; note\n", true, `{"search":["local.example","remote.example"]}`},
		{"ssh-conf", "ServerAliveInterval 1h30m\n", false, `[{"serveraliveinterval":5400}]`},
		{"ics", "BEGIN:VEVENT\nDTSTART;TZID=Etc/UTC:20260101T000000\nEND:VEVENT\n", false, `[{"type":"VEVENT","dtstart":"2026-01-01T00:00:00","dtstart_tzid":"Etc/UTC","dtstart_epoch":null,"dtstart_epoch_utc":1767225600}]`},
		{"ssh-conf", "Host example\n LocalForward 8080 localhost:80\n LocalForward 8443 localhost:443\n", true, `[{"host":"example","host_list":["example"],"localforward":["8080 localhost:80","8443 localhost:443"]}]`},
		{"sshd-conf", "Port 22\nMatch User alice\n Port 2222\nMatch all\nAcceptEnv LANG LC_*\n", true, `{"port":["22"],"acceptenv":["LANG LC_*"]}`},
		{"m3u", "#EXTM3U\n#EXTINF:42 group-title=\"a,b\", Song\ntrack.mp3\n", false, `[{"runtime":42,"group-title":"a,b","display":"Song","path":"track.mp3"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := jc.Parse(tc.name, []byte(tc.input), jc.WithRaw(tc.raw))
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(result.Data)
			if err != nil {
				t.Fatal(err)
			}
			got, want := decode(t, data), decode(t, []byte(tc.want))
			if !reflect.DeepEqual(got, want) {
				t.Error(difference(got, want))
			}
		})
	}
}

func TestBufferedRejections(t *testing.T) {
	for name, input := range map[string]string{
		"dmidecode": "Handle 0x12345, DMI type 1, 30 bytes\n",
		"xrandr":    "HDMI1 connected\n",
		"uname":     "Linux host 6.1 #1 SMP x86_64\n",
		"lsusb":     "/:  Bus 04.Port 1: Dev 1, Class=root_hub\n",
		"plist":     "bplist00",
		"nmcli":     "ens33: connected to ens33\n",
	} {
		for _, raw := range []bool{false, true} {
			if _, err := jc.Parse(name, []byte(input), jc.WithRaw(raw)); err == nil {
				t.Errorf("%s accepted unsupported input (raw=%t)", name, raw)
			}
		}
	}
}
func TestReviewFormats(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"ics", "BEGIN:vevent\nSUMMARY:A\nEND:vevent\nBEGIN:VEVENT\nSUMMARY:B\n", `[{"type":"VEVENT","summary":"A"}]`},
		{"ssh-conf", "Host app\n User alice\nMatch all\n User bob\n", `[{"host":"app","host_list":["app"],"user":"alice"},{"user":"bob"}]`},
		{"csv", "a;b\n" + strings.Repeat("1;2\n", 9) + "3;4;5\n", "[" + strings.Repeat(`{"a":"1","b":"2"},`, 9) + `{"a":"3","b":"4","null":["5"]}]`},
		{"csv", "Full Name\nAda\nBob\n", `[{"Full Name":"Ada"},{"Full Name":"Bob"}]`},
		{"csv", "\na;b\n1;2\n", `[{"a":"1","b":"2"}]`},
		{"toml", `when=1970-01-01T00:00:00.750Z
when_iso="original"
local=1970-01-01T01:00:01.50
even=1970-01-01T01:00:02.50`, `{"when":1,"when_iso":"original","local":2,"local_iso":"1970-01-01T01:00:01.500000","even":2,"even_iso":"1970-01-01T01:00:02.500000"}`},
		{"plist", `<?xml version="1.0"?><plist version="1.0"><dict><key>when</key><date>1970-01-01T01:00:00Z</date><key>when_iso</key><string>original</string></dict></plist>`, `{"when":0,"when_iso":"original"}`},
	} {
		for _, raw := range []bool{false, true} {
			opts := []jc.Option{jc.WithLocation(time.FixedZone("test", 3600)), jc.WithRaw(raw)}
			check := func(data any) {
				b, err := json.Marshal(data)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(decode(t, b), decode(t, []byte(tc.want))) {
					t.Errorf("%s raw=%v got %s want %s", tc.name, raw, b, tc.want)
				}
			}
			result, err := jc.Parse(tc.name, []byte(tc.input), opts...)
			if err != nil {
				t.Fatal(err)
			}
			check(result.Data)
			if tc.name == "csv" {
				var records []any
				if err := jc.Stream(t.Context(), "csv-s", strings.NewReader(tc.input), func(r jc.Record) error { records = append(records, r.Data); return nil }, opts...); err != nil {
					t.Fatal(err)
				}
				check(records)
			}
		}
	}
}
func TestReviewDocuments(t *testing.T) {
	docs := certificates(t)
	bundle := docs["x509-crl"] + docs["x509-csr"] + docs["x509-cert"]
	for name, input := range docs {
		for _, raw := range []bool{false, true} {
			for _, data := range []string{"", bundle} {
				r, err := jc.Parse(name, []byte(data), jc.WithRaw(raw))
				if err != nil {
					t.Fatal(name, err)
				}
				expected := any([]any{})
				if data != "" {
					single, err := jc.Parse(name, []byte(input), jc.WithRaw(raw))
					if err != nil {
						t.Fatal(err)
					}
					expected = single.Data
				}
				if !reflect.DeepEqual(r.Data, expected) {
					t.Errorf("%s raw=%v unexpected bundle selection", name, raw)
				}
			}
		}
	}
}
