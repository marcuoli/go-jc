// Package jc parses collected output without running commands or opening files.
package jc

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nao1215/jsonize/pkg/engine"
	"github.com/nao1215/jsonize/pkg/registry"
	"github.com/nao1215/jsonize/pkg/selector"
)

type State string

const (
	Success     State = "success"
	Partial     State = "partial"
	Empty       State = "empty"
	Unsupported State = "unsupported"
	Invalid     State = "invalid"
	Ambiguous   State = "ambiguous"
	Failed      State = "failed"
)

type Result struct {
	Diagnostics []Diagnostic
	Parser      string
	Variant     string
	State       State
	Data        any
}
type Diagnostic struct {
	Code    string
	Message string
	Line    int
}

// Decode projects the JSON representation into a caller-owned Go value.
func (r Result) Decode(dst any) error {
	b, err := json.Marshal(r.Data)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(dst)
}

type Options struct {
	nullNonFinite bool
	recoverLine   func(string, error) error
	buffered      bool // Buffered parsers share scanners but may use different record schemas.
	Location      *time.Location
	Strict        bool
	Raw           bool
	Platform      string
	Variant       string
	MaxBytes      int64
}
type Option func(*Options)

// WithLocation specifies the capture host's timezone for wall-clock timestamps.
func WithLocation(loc *time.Location) Option {
	return func(o *Options) {
		if loc != nil {
			o.Location = loc
		}
	}
}

// WithStreamRecovery reports recoverable malformed records in input order.
// Return nil to resume scanning. Reader, limit and consumer errors still stop Stream.
func WithStreamRecovery(report func(line string, cause error) error) Option {
	return func(o *Options) { o.recoverLine = report }
}

func (o Options) rejected(line string, cause error) error {
	if o.recoverLine == nil || o.Strict {
		return cause
	}
	return o.recoverLine(line, cause)
}

// WithNullNonFinite maps non-finite TOML and YAML numbers to JSON null.
// By default the SDK reports an error so callers can detect data loss.
func WithNullNonFinite(enabled bool) Option { return func(o *Options) { o.nullNonFinite = enabled } }

func WithStrict(enabled bool) Option { return func(o *Options) { o.Strict = enabled } }

func WithRaw(raw bool) Option        { return func(o *Options) { o.Raw = raw } }
func WithPlatform(os string) Option  { return func(o *Options) { o.Platform = os } }
func WithVariant(name string) Option { return func(o *Options) { o.Variant = name } }
func WithMaxBytes(n int64) Option    { return func(o *Options) { o.MaxBytes = n } }
func options(opts []Option) Options {
	o := Options{MaxBytes: 64 << 20, Location: time.Local}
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

// The upstream embed also contains test captures and schema examples.
// Ship only the byte-identical runtime metadata, verified in registry_test.go.
//
//go:generate go run ./internal/registrydata
//go:embed registry.zip
var registryData []byte

var embedded = sync.OnceValues(func() (*registry.Registry, error) {
	files, err := zip.NewReader(bytes.NewReader(registryData), int64(len(registryData)))
	if err != nil {
		return nil, err
	}
	reg, err := registry.Load(registry.Source{Name: "embedded", FS: files})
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
	names = append(names, "top-s")
	names = append(names, "nfsiostat-s", "ping-s", "rsync-s", "stat-s")
	names = append(names, "vmstat-s", "iostat-s", "mpstat-s", "pidstat-s", "ls-s")
	names = append(names, "git-log-s", "mbox-s", "cef-s")
	names = append(names, "csv-s", "csv-ih-s", "tsv-s", "tsv-ih-s")
	names = append(names, "syslog-s", "syslog-bsd-s", "clf-s", "traceroute-s")
	for _, p := range ExtendedCatalog() {
		if p.Hidden {
			names = append(names, strings.TrimPrefix(p.Argument, "--"))
		}
	}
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
	// jsonize consumes a single archive. Split only at archive headings and
	// leave summary messages outside the per-archive input.
	if p == nil && name == "zipinfo" && bytes.Contains(input, []byte("\nArchive:")) {
		p = func(ctx context.Context, b []byte, o Options) (any, error) {
			rows := []any{}
			for _, part := range bytes.Split(b, []byte("\nArchive:")) {
				if !bytes.HasPrefix(part, []byte("Archive:")) {
					part = append([]byte("Archive:"), part...)
				}
				part, _, _ = bytes.Cut(part, []byte("\n\n"))
				result, e := defaults.ParseReader(ctx, "zipinfo", bytes.NewReader(part), opts...)
				if e != nil {
					return nil, e
				}
				rows = append(rows, entries(result.Data)...)
			}
			return rows, nil
		}
	}
	var special any
	if p == nil && o.Variant == "" && (name == "proc" || strings.HasPrefix(name, "proc-")) {
		kind := strings.TrimPrefix(name, "proc-")
		if name == "proc" {
			kind = detectProc(string(input))
		}
		if procKinds[kind] {
			special, err = readProcData(ctx, kind, string(input), o.Raw)
			if err != errProcUnknown {
				res.Variant = kind
			} else {
				err = nil
			}
		}
		if res.Variant == "" && name == "proc" {
			special, res.Variant = procSpecial(string(input), o.Raw)
		}
	}
	if p == nil && name == "df" && o.Variant == "" {
		special, res.Variant, err = specialDF(input, o.Raw)
	}
	if p != nil {
		res.Data, err = p(ctx, input, o)
	} else if res.Variant != "" {
		res.Data = special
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
			detected, err := defaults.ParseReader(ctx, res.Parser, bytes.NewReader(input), opts...)
			detected.Variant = res.Variant
			return detected, err
		}
		raw := o.Raw
		switch res.Parser {
		case "proc", "swapon", "getfacl", "xrandr":
			raw = false
		case "ps":
			raw = true
		}
		v, e := engine.Parse(def, input, engine.Options{Raw: raw, MaxInputSize: o.MaxBytes})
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
		} else if err == nil {
			res.Data = adaptResult(res.Parser, res.Data, o, input)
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
		if res.Parser == "syslog" || res.Parser == "syslog-bsd" || res.Parser == "clf" || res.Parser == "cef" {
			line := 0
			for _, item := range v {
				for len(input) > 0 {
					var text []byte
					text, input, _ = bytes.Cut(input, []byte{'\n'})
					line++
					if len(bytes.TrimSpace(text)) > 0 {
						break
					}
				}
				row, _ := item.(map[string]any)
				if malformedLog(row) {
					res.Diagnostics = append(res.Diagnostics, Diagnostic{Code: "unparsable", Message: "unrecognized log record", Line: line})
				}
			}
			if len(res.Diagnostics) > 0 {
				res.State = Partial
				if o.Strict {
					return res, fmt.Errorf("%d unrecognized log records", len(res.Diagnostics))
				}
			}
		}
	case map[string]any:
		if len(v) == 0 {
			res.State = Empty
		}
	}
	return res, nil
}
