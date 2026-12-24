package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limit untrusted diagnostic fields before wrapping. Never let an input
// record send terminal control sequences through stderr.
func visible(s string) string {
	var b strings.Builder
	count := utf8.RuneCountInString(s)
	n := 0
	for _, r := range s {
		if n == 4096 {
			fmt.Fprintf(&b, "... (%d characters)", count)
			break
		}
		n++
		if r < 32 && r != '\t' || r >= 127 && r <= 159 {
			fmt.Fprintf(&b, "\\x%02x", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func diagnostic(w io.Writer, kind string, lines ...string) {
	width, _ := strconv.Atoi(os.Getenv("COLUMNS"))
	if width <= 0 {
		width = 80
	}
	prefix := "go-jc:  " + kind + " - "
	for i, msg := range lines {
		if msg == "" {
			continue
		}
		indent := strings.Repeat(" ", min(len(prefix), width-1))
		line := prefix
		if i > 0 {
			line = indent
			indent = strings.Repeat(" ", min(len(prefix)+4, width-1))
		}
		for _, word := range strings.Fields(visible(msg)) {
			if !strings.HasSuffix(line, " ") {
				line += " "
			}
			if utf8.RuneCountInString(line)+utf8.RuneCountInString(word) > width && strings.TrimSpace(line) != "" {
				fmt.Fprintln(w, strings.TrimRight(line, " "))
				line = indent
			}
			part := []rune(word)
			for len(part) > width-utf8.RuneCountInString(line) {
				room := width - utf8.RuneCountInString(line)
				if room < 1 {
					fmt.Fprintln(w, line)
					line = indent
					continue
				}
				fmt.Fprintln(w, line+string(part[:room]))
				part = part[room:]
				line = indent
			}
			line += string(part)
		}
		fmt.Fprintln(w, line)
	}
}

func platformWarning(parser string, warn func(...string)) {
	platform := runtime.GOOS
	if platform == "windows" {
		platform = "win32"
	}
	for _, p := range catalog {
		if p.Argument != "--"+parser || len(p.Compatible) == 0 || slices.Contains(p.Compatible, platform) {
			continue
		}
		name := "`" + p.Name + "`"
		warn(name+" command output from this OS ("+platform+") is not supported.",
			name+" command output from the following platforms is supported: "+strings.Join(p.Compatible, ", "),
			"Disregard this warning if you are processing output that came from a supported platform. (Use the -q option to suppress this warning)")
		return
	}
}

func parserDiagnostic(parser string, err error, stream, recoverLine bool) []string {
	title := "Parser issue with " + parser + ":"
	msg := "ParseError: " + err.Error()
	if stream {
		msg = streamMessage(parser, err)
		if !recoverLine && !strings.Contains(msg, "Unable to detect line endings") {
			msg += "... Use the ignore_exceptions option (-qq) to ignore streaming parser errors."
		}
	} else {
		switch parser {
		case "xml", "toml", "yaml", "x509-cert", "proc-uptime", "proc-loadavg":
			title = parser + " parser could not parse the input data."
			msg = ""
		case "uname":
			msg = "ParseError: Could not parse uname output. Make sure to use \"uname -a\"."
		case "proc":
			msg = "ParseError: Proc file could not be identified."
		case "proc-pid-stat":
			msg = "ParseError: Unable to parse /proc/<pid>/stat data"
		}
	}
	return []string{title, msg, "If this is the correct parser, try setting the locale to C (LC_ALL=C).", "For details use the -d or -dd option. Use \"go-jc -h --" + parser + "\" for help."}
}
