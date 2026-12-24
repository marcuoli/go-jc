// Command registrydata snapshots runtime data from the selected official module.
package main

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"log"
	"os"

	official "github.com/nao1215/jsonize/registry"
)

func main() {
	src := official.FS()
	names, err := fs.Glob(src, "parsers/*/*/parser.yaml")
	if err != nil || len(names) == 0 {
		log.Fatal("cannot enumerate parser definitions: ", err)
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for _, name := range append(names, "registry.yaml") {
		data, err := fs.ReadFile(src, name)
		if err != nil {
			log.Fatal(err)
		}
		w, err := z.Create(name)
		if err != nil {
			log.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			log.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("registry.zip", buf.Bytes(), 0644); err != nil {
		log.Fatal(err)
	}
}
