package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"strings"

	jc "github.com/marcuoli/go-jc"
	"go.yaml.in/yaml/v3"
)

// Release builds set version at link time. Module installations carry
// the selected tag in the Go build information.
var version string

func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "development"
}

// Bound command output before the SDK receives it. Stop and reap the
// child on overflow instead of parsing a truncated capture.
func captureCommand(cmd *exec.Cmd, limit int64) ([]byte, error) {
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(stdout, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("command output exceeds %d bytes", limit)
	}
	if err != nil {
		_ = stdout.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return nil, err
	}
	return data, cmd.Wait()
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }
func run(args []string, in io.Reader, out, stderr io.Writer) int {
	debug, help := 0, 0
	var parser string
	fail := func(err error) int {
		if debug > 0 {
			fmt.Fprintf(stderr, "go-jc parser=%q error=%T\n", parser, err)
		}
		fmt.Fprintln(stderr, err)
		return 100
	}
	ctx := context.Background()
	term := output(out)
	enc := json.NewEncoder(term)
	enc.SetEscapeHTML(false)
	encode := enc.Encode
	var opts []jc.Option
	var bounds lineRange
	var meta, recoverLine, slurp, quiet bool
	status := 0
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) > 2 && arg[0] == '-' && arg[1] != '-' && !strings.Contains(arg, ":") {
			args = append(append(args[:i:i], arg[:2], "-"+arg[2:]), args[i+1:]...)
			arg = args[i]
		}
		switch arg {
		case "-B", "--bash-comp", "-Z", "--zsh-comp", "-X", "--xonsh-comp":
			if err := completion(out, arg); err != nil {
				return fail(err)
			}
			return 0
		case "-C", "--force-color":
			term.force = true
		case "-m", "--monochrome":
			term.mono = true
		case "-d", "--debug":
			debug++
		case "-u", "--unbuffer":
			continue
		case "-q", "--quiet":
			recoverLine, quiet = quiet, true
		case "-M", "--meta-out":
			meta = true
		case "-s", "--slurp":
			slurp = true
		case "-v", "--version":
			fmt.Fprintf(out, "go-jc %s, targeting jc %s\n", buildVersion(), jc.ReferenceVersion)
			return 0
		case "-a", "--about":
			entries := jc.Catalog()
			streams, lines := 0, 0
			for _, p := range entries {
				if p.Streaming {
					streams++
				}
				if p.Slurpable {
					lines++
				}
			}
			if err := encode(map[string]any{"name": "go-jc", "reference_version": jc.ReferenceVersion, "parser_count": len(entries), "standard_parser_count": len(entries) - streams, "streaming_parser_count": streams, "slurpable_parser_count": lines, "parsers": entries}); err != nil {
				return fail(err)
			}
			return 0
		case "-h", "--help":
			help++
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
		case "-y", "--yaml-out":
			encode = func(v any) error {
				b, err := json.Marshal(v)
				if err != nil {
					return err
				}
				var node yaml.Node
				if err = yaml.Unmarshal(b, &node); err != nil {
					return err
				}
				var block func(*yaml.Node)
				block = func(n *yaml.Node) {
					if n.Kind != yaml.ScalarNode {
						n.Style = 0
					}
					for _, c := range n.Content {
						block(c)
					}
				}
				block(&node)
				b, err = yaml.Marshal(&node)
				if err != nil {
					return err
				}
				_, err = out.Write(append([]byte("---\n"), b...))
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
			var known bool
			parser, known = jc.CommandParser(args[i:])
			if !known {
				return fail(fmt.Errorf("unknown command %q", arg))
			}
			if help > 0 {
				i = len(args)
				continue
			}
			cmd := exec.CommandContext(ctx, arg, args[i+1:]...)
			cmd.Stdin = in
			cmd.Stderr = stderr
			b, err := captureCommand(cmd, 64<<20)
			if err != nil {
				if e, ok := err.(*exec.ExitError); ok {
					status = e.ExitCode()
				} else {
					return fail(err)
				}
			}
			in = bytes.NewReader(b)
			i = len(args)
		}
	}
	if help > 0 {
		fmt.Fprintln(out, "go-jc [--auto | --PARSER] [-pryMs] [START:END] | go-jc COMMAND [ARGS...] | go-jc --list")
		for _, p := range jc.Catalog() {
			if parser == "" || p.Argument == "--"+parser {
				fmt.Fprintln(out, p.Argument, p.Description)
				if help > 1 || parser != "" {
					fmt.Fprintf(out, "  version %s, streaming=%t, slurp=%t, commands=%v\n", p.Version, p.Streaming, p.Slurpable, p.Commands)
				}
			}
		}
		return 0
	}
	if debug > 1 {
		fmt.Fprintf(stderr, "go-jc parser=%q slurp=%t meta=%t\n", parser, slurp, meta)
	}
	in, err := bounds.apply(in)
	if err != nil {
		return fail(err)
	}
	if slurp {
		allowed := false
		for _, p := range jc.Catalog() {
			if p.Argument == "--"+parser {
				allowed = p.Slurpable
			}
		}
		if !allowed {
			return fail(fmt.Errorf("cannot slurp %q", parser))
		}
		sc := bufio.NewScanner(in)
		sc.Buffer(nil, 64<<20)
		rows := []any{}
		for sc.Scan() {
			r, e := jc.Parse(parser, sc.Bytes(), opts...)
			if e != nil {
				return fail(e)
			}
			rows = append(rows, r.Data)
		}
		if err := sc.Err(); err != nil {
			return fail(err)
		}
		if meta {
			bounds.annotate(parser, rows, true, false)
		}
		if err := encode(rows); err != nil {
			return fail(err)
		}
		return status
	}
	if strings.HasSuffix(parser, "-s") && parser != "airport-s" {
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
		return fail(err)
	}
	if meta {
		bounds.annotate(res.Parser, res.Data, true, false)
	}
	if err = encode(res.Data); err != nil {
		return fail(err)
	}
	return status
}
