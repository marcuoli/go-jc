package jc_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	jc "github.com/marcuoli/go-jc"
)

func TestConcurrentAuto(t *testing.T) {
	for range 8 {
		t.Run("archive", func(t *testing.T) {
			t.Parallel()
			direct, err := jc.Parse("df", []byte(disk))
			if err != nil {
				t.Fatal(err)
			}
			auto, err := jc.ParseAuto(t.Context(), []byte(disk))
			if err != nil || auto.Parser != "df" || !reflect.DeepEqual(auto.Data, direct.Data) {
				t.Fatalf("%+v %v", auto, err)
			}
		})
	}
}
func TestSeparateRegistry(t *testing.T) {
	r := jc.NewRegistry()
	p := func(_ context.Context, b []byte, _ jc.Options) (any, error) { return string(b), nil }
	if err := r.Register("local", p); err != nil {
		t.Fatal(err)
	}
	if err := r.Register("local", p); err == nil {
		t.Fatal("accepted duplicate")
	}
	res, err := r.ParseReader(t.Context(), "local", strings.NewReader("test"))
	if err != nil || res.Data != "test" {
		t.Fatal(res, err)
	}
	if _, err := jc.Parse("local", []byte("test")); err == nil {
		t.Fatal("custom parser escaped private registry")
	}
}
