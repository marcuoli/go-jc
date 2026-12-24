package jc

import (
	_ "embed"
	"encoding/json"
	"slices"
	"strings"
)

// ReferenceVersion identifies the jc parser catalog used for comparisons.
const ReferenceVersion = "1.27.0"

//go:embed catalog.json
var catalog []byte

//go:embed extended.json
var extended []byte

//go:embed platforms.json
var platforms []byte

var compatible = func() map[string]string {
	var groups map[string][]string
	if err := json.Unmarshal(platforms, &groups); err != nil {
		panic(err)
	}
	out := map[string]string{}
	for group, names := range groups {
		for _, name := range names {
			out[name] = group
		}
	}
	return out
}()

// ParserInfo describes an upstream parser. Version refers to the upstream implementation.
type ParserInfo struct {
	Compatible  []string `json:"compatible,omitempty"`
	Hidden      bool     `json:"hidden,omitempty"`
	Deprecated  bool     `json:"deprecated,omitempty"`
	Name        string   `json:"name"`
	Argument    string   `json:"argument"`
	Description string   `json:"description"`
	Version     string   `json:"version"`
	Commands    []string `json:"magic_commands"`
	Tags        []string `json:"tags"`
	Streaming   bool     `json:"streaming"`
	Slurpable   bool     `json:"slurpable"`
}

// Catalog returns an independent snapshot of the reference catalog.
func Catalog() []ParserInfo { return metadata(catalog) }
func metadata(data []byte) []ParserInfo {
	var entries []ParserInfo
	if err := json.Unmarshal(data, &entries); err != nil {
		panic(err)
	}
	for i, p := range entries {
		entries[i].Compatible = strings.Fields(compatible[p.Name])
	}
	return entries
}

// ExtendedCatalog includes hidden proc readers and deprecated airport commands.
func ExtendedCatalog() []ParserInfo {
	return append(Catalog(), metadata(extended)...)
}

// CommandParser resolves the longest known command prefix without running it.
func CommandParser(args []string) (string, bool) {
	var name string
	longest := 0
	for _, p := range ExtendedCatalog() {
		for _, command := range p.Commands {
			fields := strings.Fields(command)
			if n := len(fields); n > longest && n <= len(args) && slices.Equal(fields, args[:n]) {
				longest = n
				name = strings.TrimPrefix(p.Argument, "--")
			}
		}
	}
	return name, longest > 0
}
