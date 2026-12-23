package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	jc "github.com/marcuoli/go-jc"
	"go.yaml.in/yaml/v3"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
func run(args []string, in io.Reader, out, stderr io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(stderr, err); return 100 }
	ctx := context.Background()
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	encode := enc.Encode
	var opts []jc.Option
	var parser string
	var bounds lineRange
	var meta, recoverLine bool
	status := 0
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-q", "--quiet", "-m", "--monochrome":
			continue
		case "-qq":
			recoverLine = true
		case "--meta-out":
			meta = true
		case "-h", "--help":
			fmt.Fprintln(out, "go-jc [--auto | --PARSER] [-p] [-r] [-y] | go-jc COMMAND [ARGS...] | go-jc --list")
			return 0
		case "--list":
			names, err := jc.Parsers()
			if err != nil {
				return fail(err)
			}
			for _, n := range names {
				fmt.Fprintln(out, n)
			}
			return 0
		case "-p", "--pretty":
			enc.SetIndent("", "  ")
		case "-r", "--raw":
			opts = append(opts, jc.WithRaw(true))
		case "-y", "--yaml":
			encode = func(v any) error {
				b, err := yaml.Marshal(v)
				if err != nil {
					return err
				}
				_, err = out.Write(b)
				return err
			}
		case "--auto":
			parser = ""
		case "--strict":
			opts = append(opts, jc.WithStrict(true))
		case "--platform", "--variant":
			i++
			if i == len(args) {
				return fail(fmt.Errorf("missing value for %s", arg))
			}
			if arg == "--platform" {
				opts = append(opts, jc.WithPlatform(args[i]))
			} else {
				opts = append(opts, jc.WithVariant(args[i]))
			}
		default:
			if strings.Contains(arg, ":") && strings.Trim(arg, "0123456789-:") == "" {
				var err error
				bounds, err = parseRange(arg)
				if err != nil {
					return fail(err)
				}
				continue
			}
			if strings.HasPrefix(arg, "--") {
				parser = strings.TrimPrefix(arg, "--")
				continue
			}
			if strings.HasPrefix(arg, "-") || parser != "" {
				return fail(fmt.Errorf("unexpected argument %s", arg))
			}
			parser = arg
			cmd := exec.CommandContext(ctx, arg, args[i+1:]...)
			cmd.Stdin = in
			cmd.Stderr = stderr
			b, err := cmd.Output()
			if err != nil {
				if e, ok := err.(*exec.ExitError); ok {
					status = e.ExitCode()
				} else {
					return fail(err)
				}
			}
			in = strings.NewReader(string(b))
			i = len(args)
		}
	}
	in, err := bounds.apply(in)
	if err != nil {
		return fail(err)
	}
	if strings.HasSuffix(parser, "-s") {
		if err := jc.Stream(ctx, parser, in, func(r jc.Record) error {
			if meta || recoverLine {
				bounds.annotate(parser, r.Data, meta, recoverLine)
			}
			return encode(r.Data)
		}, opts...); err != nil {
			return fail(err)
		}
		return status
	}
	res, err := jc.ParseReader(ctx, parser, in, opts...)
	if err != nil {
		return status + fail(err)
	}
	if meta {
		bounds.annotate(res.Parser, res.Data, true, false)
	}
	if err = encode(res.Data); err != nil {
		return status + fail(err)
	}
	return status
}
