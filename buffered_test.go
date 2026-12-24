package jc_test

import (
	"encoding/json"
	"reflect"
	"testing"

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
