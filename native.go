package jc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"go.yaml.in/yaml/v3"
	"io"
	"math/big"
	"strconv"
	"strings"
)

var native = map[string]Parser{
	"ifconfig": unixInterfaces, "ipconfig": windowsInterfaces, "upower": power,
	"netstat": parseNetstat,
	"ps":      parsePS, "xrandr": display, "lsusb": parseUSB, "nmcli": parseNM, "dig": parseDig,
	"lsblk": parseBlocks,
	"ss":    parseSS,
	"ls":    capture("ls"), "stat": capture("stat"), "ping": capture("ping"), "rsync": capture("rsync"), "top": capture("top"),
	"uname": clockData("uname"), "date": clockData("date"), "timedatectl": clockData("timedatectl"), "uptime": clockData("uptime"), "ver": versionText, "sfdisk": disks,
	"cksum": simpleOutput("cksum"), "xprop": xProperties, "airport": airportInfo, "airport-s": airportScan, "systeminfo": windowsInfo, "lpstat": printers, "getfacl": aclEntries, "ldd": linkedLibraries, "efibootmgr": efiBoot, "gpg": simpleOutput("gpg"), "last": parseLast, "who": parseWho, "udevadm": simpleOutput("udevadm"),
	"lspci": simpleOutput("lspci"), "hciconfig": simpleOutput("hciconfig"), "bluetoothctl": simpleOutput("bluetoothctl"),
	"x509-cert": documents("x509-cert"), "x509-csr": documents("x509-csr"), "x509-crl": documents("x509-crl"),
	"acpi": deviceRows("acpi"), "ansible-list-tags": ansible, "apachectl": apache, "apt-get-sqq": deviceRows("apt-get-sqq"),
	"cbt": bigtable, "certbot": certbot, "conntrack": conntrack, "finger": deviceRows("finger"), "iftop": bandwidth, "ip-address": parseIP,
	"iptables": rules, "iw-scan": deviceRows("iw-scan"), "iwconfig": deviceRows("iwconfig"), "nftables": nft,
	"openvpn": vpnStatus, "prometheus": metrics, "route-print": routePrint, "systemextensionsctl": deviceRows("systemextensionsctl"),
	"ufw": ufw, "ufw-appinfo": ufwProfile, "veracrypt": deviceRows("veracrypt"), "wg-show": wireguard,
	"plist": propertyList, "srt": subtitles, "time": parseTiming, "host": parseHost, "pacman": packageDetails("pacman"),
	"update-alt-gs": records("update-alt-gs"), "update-alt-q": adminFields("update-alt-q"),
	"needrestart": adminFields("needrestart"), "nsd-control": adminFields("nsd-control"),
	"postconf": records("postconf"), "php-fpm": adminFields("php-fpm"), "dpkg-l": records("dpkg-l"),
	"net-localgroup": accounts("net-localgroup"), "net-user": accounts("net-user"),
	"zpool-iostat": pools(false), "zpool-status": pools(true), "ics": parseCalendar, "mdadm": parseRAID,
	"dmidecode": dmi, "dir": windowsDir, "pci-ids": pciIDs, "netrc": netrc, "jwt": parseJWT, "datetime-iso": isoDate, "url": parseURL,
	"pkg-index-apk": readBlocks("pkg-index-apk"), "pkg-index-deb": readBlocks("pkg-index-deb"), "git-diff": records("git-diff"), "hash": records("hash"),
	"nfsiostat": table("nfsiostat"),
	"vmstat":    table("vmstat"), "iostat": table("iostat"), "mpstat": table("mpstat"), "pidstat": table("pidstat"),
	"git-log": table("git-log"), "mbox": table("mbox"), "cef": table("cef"), "kconfig": kconfig, "ethtool": ethernet, "systemctl-ls": systemTable("systemctl-ls"),
	"tracepath": parseTracepath, "traceroute": trace, "ntpq": systemTable("ntpq"), "upsc": upsc, "rpm-qi": packageDetails("rpm-qi"),
	"systemctl-lj": systemTable("systemctl-lj"), "systemctl-luf": systemTable("systemctl-luf"),
	"asciitable": systemTable("asciitable"), "asciitable-m": systemTable("asciitable-m"),
	"jobs": records("jobs"), "typeset": declarations, "brew-search": records("brew-search"),
	"crontab": cron(false), "crontab-u": cron(true), "m3u": playlist,
	"file": lines("file"), "findmnt": findMounts, "ip-route": records("ip-route"), "find": records("find"), "os-prober": records("os-prober"),
	"apt-cache-show": packageDetails("apt-cache-show"), "pip-show": pipShow,
	"ssh-conf": sshConfig(false), "sshd-conf": sshConfig(true), "timestamp": timestamp,
	"shadow": records("shadow"), "gshadow": records("gshadow"), "pgpass": records("pgpass"),
	"known-hosts": records("known-hosts"), "authorized-keys": records("authorized-keys"),
	"jar-manifest": readBlocks("jar-manifest"), "http-headers": httpHeaders, "curl-head": httpHeaders,
	"git-ls-remote": records("git-ls-remote"), "history": records("history"), "pip-list": records("pip-list"),
	"syslog": table("syslog"), "syslog-bsd": table("syslog-bsd"), "clf": table("clf"),
	"xml": parseXML, "toml": parseTOML, "semver": parseVersion, "email-address": parseEmail, "path": parsePath, "path-list": parsePaths,
	"arp": parseARP, "route": parseRoute, "blkid": parseBlkid,
	"lsof": storageRows("lsof"), "lsattr": storageRows("lsattr"), "swapon": storageRows("swapon"), "fstab": config("fstab"), "mount": parseMount, "resolve-conf": config("resolve-conf"), "hashsum": config("hashsum"),
	"ini": config("ini"), "ini-dup": config("ini-dup"), "kv-dup": config("ini-dup"), "lsb-release": config("lsb-release"),
	"tnsnames": parseTNS,
	"free":     parseFree, "yaml": parseYAML,
	"hosts": lines("hosts"), "os-release": lines("os-release"), "env": lines("env"),
	"sysctl": parseSysctl, "kv": config("ini"), "passwd": lines("passwd"), "group": lines("group"),
	"csv": table("csv"), "csv-ih": table("csv-ih"), "tsv": table("tsv"), "tsv-ih": table("tsv-ih"),
}

func parseYAML(_ context.Context, b []byte, o Options) (any, error) {
	docs := []any{}
	d := yaml.NewDecoder(bytes.NewReader(b))
	for {
		var data any
		if err := d.Decode(&data); err == io.EOF {
			return docs, nil
		} else if err != nil {
			return nil, err
		}
		if o.nullNonFinite {
			data = finiteValues(data)
		}
		// YAML permits non-string mapping keys and non-finite floats.
		// Reject values that would fail later during archive serialization.
		if _, err := json.Marshal(data); err != nil {
			return nil, fmt.Errorf("YAML document %d: %w", len(docs)+1, err)
		}
		docs = append(docs, data)
	}
}
func number(s string, raw bool) any {
	if raw {
		return s
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i
	}
	return s
}
func parseFree(ctx context.Context, b []byte, o Options) (any, error) {
	rows := []any{}
	modern := bytes.Contains(b, []byte("Gi")) || bytes.Contains(b, []byte("Mi")) || bytes.Contains(b, []byte("Ki"))
	var header []string
	for _, line := range strings.Split(string(b), "\n") {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if header == nil || fields[0] == "total" {
			if fields[0] != "total" {
				return nil, errors.New("missing free header")
			}
			header = fields
			continue
		}
		if !strings.HasSuffix(fields[0], ":") || len(fields) < 4 || len(fields) > len(header)+1 {
			return nil, errors.New("invalid free row")
		}
		row := map[string]any{"type": strings.TrimSuffix(fields[0], ":")}
		for i, s := range fields[1:] {
			key := strings.ReplaceAll(header[i], "/", "_")
			row[key] = number(s, o.Raw)
			if o.Raw || !strings.ContainsAny(s, "KMGTPEZYBki") {
				continue
			}
			base := int64(1024)
			if modern && !strings.HasSuffix(s, "i") {
				base = 1000
			}
			if size, ok := scaledDF(s, base).(*big.Int); ok {
				row[key+"_bytes"] = size
				// Round KiB independently while preserving the byte count.
				units, rem := new(big.Int).QuoRem(size, big.NewInt(1024), new(big.Int))
				if rem.Int64() > 512 || rem.Int64() == 512 && units.Bit(0) != 0 {
					units.Add(units, big.NewInt(1))
				}
				row[key] = units
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func lines(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		obj := map[string]any{}
		lastEnv := ""
		for i, line := range strings.Split(string(b), "\n") {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			line = strings.TrimSuffix(line, "\r")
			if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			bad := fmt.Errorf("invalid %s line %d", name, i+1)
			switch name {
			case "file":
				file, desc, ok := strings.Cut(line, ": ")
				if j := strings.Index(line, ":  "); j >= 0 {
					file, desc = line[:j], line[j+1:]
				}
				if ok {
					rows = append(rows, map[string]any{"filename": file, "type": strings.TrimSpace(desc)})
				}
				continue
			case "hosts":
				text, _, _ := strings.Cut(line, "#")
				fields := strings.Fields(text)
				if len(fields) < 2 {
					return nil, bad
				}
				rows = append(rows, map[string]any{"ip": fields[0], "hostname": fields[1:]})
			case "passwd", "group":
				f := strings.Split(line, ":")
				if name == "passwd" {
					if len(f) != 7 {
						return nil, bad
					}
					rows = append(rows, map[string]any{"username": f[0], "password": f[1], "uid": number(f[2], o.Raw), "gid": number(f[3], o.Raw), "comment": f[4], "home": f[5], "shell": f[6]})
				} else {
					if len(f) != 4 {
						return nil, bad
					}
					var members any = strings.Split(f[3], ",")
					if !o.Raw {
						members = strings.FieldsFunc(f[3], func(r rune) bool { return r == ',' })
					}
					rows = append(rows, map[string]any{"group_name": f[0], "password": f[1], "gid": number(f[2], o.Raw), "members": members})
				}
			default:
				k, v, ok := strings.Cut(line, "=")
				if name == "env" {
					if lastEnv != "" && (!ok || strings.ContainsAny(k, " \t")) {
						if o.Raw {
							obj[lastEnv] = asText(obj[lastEnv]) + "\n" + line
						} else {
							prev := rows[len(rows)-1].(map[string]any)
							prev["value"] = asText(prev["value"]) + "\n" + line
						}
						continue
					}
					lastEnv = k
				}
				if !ok {
					return nil, bad
				}
				if name != "env" {
					k = strings.TrimSpace(k)
					v = strings.TrimSpace(v)
				}
				switch {
				case name == "env" && !o.Raw:
					rows = append(rows, map[string]any{"name": k, "value": v})
				case name == "sysctl":
					obj[k] = number(v, o.Raw)
				case name == "os-release" && !o.Raw:
					obj[k] = strings.Trim(v, "\"'")
				default:
					obj[k] = v
				}
			}
		}
		if name == "sysctl" || name == "os-release" || name == "env" && o.Raw {
			return obj, nil
		}
		return rows, nil
	}
}

type Record struct{ Data any }

func table(name string) Parser {
	return func(ctx context.Context, b []byte, o Options) (any, error) {
		rows := []any{}
		// Buffered log readers collect every malformed row for ParseReader's
		// partial result. Only mpstat needs to reject a shifted column here.
		err := Stream(ctx, name+"-s", bytes.NewReader(b), func(r Record) error { rows = append(rows, r.Data); return nil }, WithRaw(o.Raw), WithLocation(o.Location), func(opts *Options) { opts.buffered = true }, WithStrict(name == "mpstat" && o.Strict))
		return rows, err
	}
}

// Stream emits records as they arrive. The caller retains ownership of the reader.
func Stream(ctx context.Context, name string, r io.Reader, emit func(Record) error, opts ...Option) error {
	switch name {
	case "top-s":
		return streamTop(ctx, r, options(opts), emit)
	case "rsync-s":
		return streamRsync(ctx, r, options(opts), emit)
	case "ping-s", "nfsiostat-s", "stat-s":
		return monitor(ctx, name, r, options(opts), emit)
	case "vmstat-s", "iostat-s", "mpstat-s", "pidstat-s":
		return performance(ctx, name, r, options(opts), emit)
	case "ls-s":
		return streamLS(ctx, r, options(opts), emit)
	case "traceroute-s":
		return streamTrace(ctx, r, options(opts).Raw, false, emit)
	case "git-log-s", "mbox-s":
		return streamMessages(ctx, name, r, options(opts), emit)
	case "syslog-s", "syslog-bsd-s", "clf-s", "cef-s":
		return streamLog(ctx, strings.TrimSuffix(name, "-s"), r, options(opts), emit)
	case "csv-s", "csv-ih-s", "tsv-s", "tsv-ih-s":
	default:
		return fmt.Errorf("unsupported stream %q", name)
	}
	// Sample bounded physical lines, retaining the original bytes for quoted
	// records and replaying the sample before reading the rest of the stream.
	br := bufio.NewReader(contextReader{ctx, r})
	var prefix bytes.Buffer
	lines := 0
	for lines < 100 && prefix.Len() < 64<<20 {
		part, err := br.ReadSlice('\n')
		prefix.Write(part)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil && err != io.EOF {
			return err
		}
		if len(part) > 0 {
			lines++
		}
		if err == io.EOF {
			break
		}
	}
	sample := bytes.TrimPrefix(prefix.Bytes(), []byte("\xef\xbb\xbf"))
	if lines == 1 && !options(opts).buffered && len(bytes.TrimSpace(sample)) > 0 {
		return fmt.Errorf("Unable to detect line endings. Please try the non-streaming %s parser instead.", strings.ToUpper(name[:3]))
	}
	if options(opts).buffered && bytes.ContainsRune(sample, '\r') && !bytes.ContainsRune(sample, '\n') {
		sample = bytes.ReplaceAll(sample, []byte("\r"), []byte("\n"))
	}
	comma, trim := csvDialect(sample)
	r = io.MultiReader(bytes.NewReader(sample), br)
	d := csv.NewReader(contextReader{ctx, r})
	d.Comma = comma
	d.TrimLeadingSpace = trim
	if strings.HasPrefix(name, "tsv") {
		d.Comma = '\t'
		d.TrimLeadingSpace = false
	}
	// jc follows csv.DictReader for headers, but numbers every row
	// independently in ignore-header mode.
	d.FieldsPerRecord = -1
	d.LazyQuotes = true
	ignoreHeader := strings.Contains(name, "-ih-")
	var header []string
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fields, err := d.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !ignoreHeader && header == nil {
			header = fields
			continue
		}
		row := make(map[string]any, len(fields))
		if ignoreHeader {
			for i, v := range fields {
				row["c"+strconv.Itoa(i)] = v
			}
		} else {
			for i, key := range header {
				if i < len(fields) {
					row[key] = fields[i]
				} else {
					row[key] = nil
				}
			}
			// Python's None key is serialized as the string "null".
			if len(fields) > len(header) {
				row["null"] = fields[len(header):]
			}
		}
		if err = emit(Record{Data: row}); err != nil {
			return err
		}
	}
}
func csvDialect(sample []byte) (rune, bool) {
	var masked strings.Builder
	quoted := false
	for _, c := range string(sample) {
		if c == '"' {
			quoted = !quoted
		}
		if !quoted || c == '"' {
			masked.WriteRune(c)
		}
	}
	// jc reads up to 100 physical lines but infers the dialect only from
	// the first ten nonblank records, after masking quoted newlines.
	rows := make([]string, 0, 10)
	for line := range strings.SplitSeq(masked.String(), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) != "" {
			rows = append(rows, line)
		}
		if len(rows) == 10 {
			break
		}
	}
	if len(rows) == 0 {
		return ',', false
	}
	header := rows[0]
	sniff := strings.Join(rows, "\n")
	for _, sep := range []string{",", "\t", "|", ";", ":", " "} {
		count := strings.Count(header, sep)
		if count == 0 {
			continue
		}
		consistent := true
		for _, row := range rows[1:] {
			if strings.Count(row, sep) != count {
				consistent = false
				break
			}
		}
		if !consistent && !strings.Contains(header, "\""+sep) && !strings.Contains(header, sep+"\"") {
			continue
		}
		trim := sep != " " && sep != "\t" && (count == strings.Count(header, sep+" ") || strings.Contains(sniff, sep+" \""))
		return rune(sep[0]), trim
	}
	return ',', false
}
