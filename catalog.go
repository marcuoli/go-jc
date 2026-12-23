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

// ParserInfo describes an upstream parser. Version refers to the upstream implementation.
type ParserInfo struct {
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
func Catalog() []ParserInfo {
	var entries []ParserInfo
	if err := json.Unmarshal(catalog, &entries); err != nil {
		panic(err)
	}
	return entries
}

// CommandParser resolves the longest known command prefix without running it.
func CommandParser(args []string) (string, bool) {
	var name string
	longest := 0
	for _, p := range Catalog() {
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
