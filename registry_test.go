package jc

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"testing"

	official "github.com/nao1215/jsonize/registry"
)

func TestRegistrySnapshot(t *testing.T) {
	z, err := zip.NewReader(bytes.NewReader(registryData), int64(len(registryData)))
	if err != nil {
		t.Fatal(err)
	}
	src := official.FS()
	names, err := fs.Glob(src, "parsers/*/*/parser.yaml")
	if err != nil || len(names) == 0 || len(z.File) != len(names)+1 {
		t.Fatalf("registry inventory changed, run go generate . (%v)", err)
	}
	for _, name := range append(names, "registry.yaml") {
		want, err := fs.ReadFile(src, name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := fs.ReadFile(z, name)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("stale or missing data for %s, run go generate .", name)
		}
	}
}
