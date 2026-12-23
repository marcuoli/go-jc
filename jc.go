// Package jc parses collected output without running commands or opening files.
package jc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/nao1215/jsonize/pkg/engine"
	"github.com/nao1215/jsonize/pkg/registry"
	"github.com/nao1215/jsonize/pkg/selector"
	official "github.com/nao1215/jsonize/registry"
)

type State string

const (
	Success     State = "success"
	Empty       State = "empty"
	Unsupported State = "unsupported"
	Invalid     State = "invalid"
	Ambiguous   State = "ambiguous"
	Failed      State = "failed"
)

type Result struct {
	Parser  string
	Variant string
	State   State
	Data    any
}
type Options struct {
	Raw      bool
	Platform string
	Variant  string
	MaxBytes int64
}
type Option func(*Options)

func WithRaw(raw bool) Option        { return func(o *Options) { o.Raw = raw } }
func WithPlatform(os string) Option  { return func(o *Options) { o.Platform = os } }
func WithVariant(name string) Option { return func(o *Options) { o.Variant = name } }
func WithMaxBytes(n int64) Option    { return func(o *Options) { o.MaxBytes = n } }
func options(opts []Option) Options {
	o := Options{MaxBytes: 64 << 20}
	for _, f := range opts {
		f(&o)
	}
	return o
}

type Parser func(context.Context, []byte, Options) (any, error)
type Registry struct {
	mu     sync.RWMutex
	custom map[string]Parser
}

func NewRegistry() *Registry { return &Registry{custom: make(map[string]Parser)} }
func (r *Registry) Register(name string, p Parser) error {
	if name == "" || p == nil {
		return errors.New("name and parser required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.custom[name] != nil || native[name] != nil {
		return fmt.Errorf("duplicate parser %q", name)
	}
	if r.custom == nil {
		r.custom = make(map[string]Parser)
	}
	r.custom[name] = p
	return nil
}

var defaults = NewRegistry()
var embedded = sync.OnceValues(func() (*registry.Registry, error) {
	reg, err := registry.Load(registry.Source{Name: "embedded", FS: official.FS()})
	if err != nil {
		return nil, err
	}
	return reg, errors.Join(reg.Problems...)
})

// Parsers includes the underlying jsonize commands. A listed name does not imply jc schema parity.
func Parsers() ([]string, error) {
	reg, err := embedded()
	if err != nil {
		return nil, err
	}
	names := slices.Clone(reg.Commands())
	names = append(names, "csv-s", "csv-ih-s", "tsv-s", "tsv-ih-s")
	names = append(names, "syslog-s", "syslog-bsd-s", "clf-s")
	for n := range native {
		names = append(names, n)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func Parse(name string, input []byte, opts ...Option) (Result, error) {
	return ParseReader(context.Background(), name, bytes.NewReader(input), opts...)
}
func ParseAuto(ctx context.Context, input []byte, opts ...Option) (Result, error) {
	return ParseReader(ctx, "", bytes.NewReader(input), opts...)
}
func ParseReader(ctx context.Context, name string, reader io.Reader, opts ...Option) (Result, error) {
	return defaults.ParseReader(ctx, name, reader, opts...)
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}

func (r *Registry) ParseReader(ctx context.Context, name string, reader io.Reader, opts ...Option) (Result, error) {
	res := Result{Parser: name, State: Failed}
	o := options(opts)
	if o.MaxBytes <= 0 || o.MaxBytes >= 1<<63-1 {
		return res, errors.New("invalid input limit")
	}
	input, err := io.ReadAll(io.LimitReader(contextReader{ctx, reader}, o.MaxBytes+1))
	if err != nil {
		return res, err
	}
	if int64(len(input)) > o.MaxBytes {
		return res, errors.New("input exceeds byte limit")
	}
	r.mu.RLock()
	p := r.custom[name]
	r.mu.RUnlock()
	if p == nil {
		p = native[name]
	}
	if p != nil {
		res.Data, err = p(ctx, input, o)
	} else {
		reg, e := embedded()
		if e != nil {
			return res, e
		}
		choice, e := selector.Select(reg, selector.Context{Parser: name, OS: o.Platform, Variant: o.Variant, Input: input})
		if e != nil {
			res.State = Invalid
			var unknown *selector.UnknownParserError
			var ambiguous *selector.AmbiguousError
			if errors.As(e, &unknown) {
				res.State = Unsupported
			}
			if errors.As(e, &ambiguous) {
				res.State = Ambiguous
			}
			return res, e
		}
		def := choice.Entry.Def
		res.Parser, res.Variant, _ = strings.Cut(def.ID(), "/")
		if name == "" && native[res.Parser] != nil {
			return defaults.ParseReader(ctx, res.Parser, bytes.NewReader(input), opts...)
		}
		v, e := engine.Parse(def, input, engine.Options{Raw: o.Raw, MaxInputSize: o.MaxBytes})
		if e != nil {
			res.State = Invalid
			return res, e
		}
		// Keep third-party ordered objects private and preserve integers above 2^53.
		data, e := json.Marshal(v)
		if e != nil {
			return res, e
		}
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		err = decoder.Decode(&res.Data)
		if res.Parser == "df" {
			adaptDF(res.Data, res.Variant, o.Raw)
		}
	}
	if err != nil {
		res.State = Invalid
		return res, err
	}
	if err = ctx.Err(); err != nil {
		return res, err
	}
	res.State = Success
	switch v := res.Data.(type) {
	case nil:
		res.State = Empty
	case []any:
		if len(v) == 0 {
			res.State = Empty
		}
	case map[string]any:
		if len(v) == 0 {
			res.State = Empty
		}
	}
	return res, nil
}
