package main

import (
	"fmt"
	jc "github.com/marcuoli/go-jc"
	"io"
	"slices"
	"strings"
	"sync"
)

var catalog = jc.ExtendedCatalog()
var additional = sync.OnceValue(func() []string { names, _ := jc.Parsers(); return names })

func knownParser(name string) bool {
	for _, p := range catalog {
		if p.Argument == "--"+name {
			return true
		}
	}
	return slices.Contains(additional(), name)
}
func aboutData() map[string]any {
	streams, lines := 0, 0
	for _, p := range catalog {
		if p.Streaming {
			streams++
		}
		if p.Slurpable {
			lines++
		}
	}
	return map[string]any{"name": "go-jc", "version": buildVersion(), "reference_version": jc.ReferenceVersion, "description": "JSON Convert", "website": "https://github.com/marcuoli/go-jc", "license": "MIT", "parser_count": len(catalog), "standard_parser_count": len(catalog) - streams, "streaming_parser_count": streams, "plugin_parser_count": 0, "slurpable_parser_count": lines, "parsers": catalog}
}
func helpText(out io.Writer, level int, parser string) {
	fmt.Fprintln(out, "go-jc [START:END] [OPTIONS] --PARSER\n go-jc [OPTIONS] COMMAND [ARGS...]\n go-jc [OPTIONS] /proc/FILE ...")
	fmt.Fprintln(out, "-a --about    -h --help     -v --version   -p --pretty   -r --raw\n-y --yaml-out -m --monochrome -C --force-color -M --meta-out -s --slurp\n-q --quiet    -qq recover streaming errors   -d --debug   -u --unbuffer\n-B --bash-comp    -Z --zsh-comp    -X --xonsh-comp\n--list --auto --strict --variant NAME --platform OS")
	for _, p := range catalog {
		if parser == "" && level < 2 && (p.Hidden || p.Deprecated) {
			continue
		}
		if parser != "" && p.Argument != "--"+parser {
			continue
		}
		line := p.Argument
		for _, word := range strings.Fields(p.Description) {
			if len(line)+1+len(word) > 80 {
				fmt.Fprintln(out, line)
				line = " "
			}
			line += " " + word
		}
		fmt.Fprintln(out, line)
		if level > 1 || parser != "" {
			fmt.Fprintf(out, "  version %s, streaming=%t, slurp=%t\n", p.Version, p.Streaming, p.Slurpable)
			for _, cmd := range p.Commands {
				fmt.Fprintln(out, "  go-jc", cmd)
			}
		}
	}
	if level >= 3 {
		for _, category := range []string{"streaming", "slurpable", "binary", "file", "command", "string"} {
			fmt.Fprintln(out, category+" parsers")
			for _, p := range catalog {
				if slices.Contains(p.Tags, category) || category == "streaming" && p.Streaming || category == "slurpable" && p.Slurpable {
					fmt.Fprintln(out, " ", p.Argument)
				}
			}
		}
	}
}

func warnLog(parser string, data any, warn func(string)) {
	switch parser {
	case "syslog-s", "syslog-bsd-s", "cef-s", "syslog", "syslog-bsd", "cef":
		if row, ok := data.(map[string]any); ok && len(row) == 1 {
			if line, ok := row["unparsable"].(string); ok {
				if parser == "cef" {
					warn("Unparsable CEF line found: " + line)
				} else {
					warn("Unparsable line found: " + line)
				}
			}
		}
	}
}
