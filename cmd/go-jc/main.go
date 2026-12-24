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
	"slices"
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
	var md metadata
	var procFiles [][]byte
	var unknown []string
	var binary, streaming, allowed, auto bool
	var about, versionInfo, list bool
	var shell string
	var meta, recoverLine, slurp, quiet bool
	warnings := func(lines ...string) {
		if !quiet {
			diagnostic(stderr, "Warning", lines...)
		}
	}
	warn := func(s string) { warnings(s) }
	failure := func(lines ...string) int { diagnostic(stderr, "Error", lines...); return min(md.status+100, 255) }
	fail := func(err error) int {
		if debug > 0 {
			fmt.Fprintf(stderr, "go-jc parser=%q error=%T\n", parser, err)
		}
		return failure(err.Error())
	}
	parseFail := func(err error, stream bool) int {
		if debug > 0 || parser == "" || strings.HasPrefix(err.Error(), "input exceeds") || strings.Contains(err.Error(), "token too long") {
			return fail(err)
		}
		return failure(parserDiagnostic(parser, err, stream, recoverLine)...)
	}
	ctx := context.Background()
	term := output(out)
	defer term.restore()
	enc := json.NewEncoder(term)
	enc.SetEscapeHTML(false)
	encode := enc.Encode
	opts := []jc.Option{jc.WithNullNonFinite(true)}
	bounds := &md.lineRange
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) > 2 && arg[0] == '-' && arg[1] != '-' && !strings.Contains(arg, ":") {
			args = append(append(args[:i:i], arg[:2], "-"+arg[2:]), args[i+1:]...)
			arg = args[i]
		}
		switch arg {
		case "-B", "--bash-comp", "-Z", "--zsh-comp", "-X", "--xonsh-comp":
			if shell == "" || arg == "-B" || arg == "--bash-comp" || (shell == "-X" || shell == "--xonsh-comp") && (arg == "-Z" || arg == "--zsh-comp") {
				shell = arg
			}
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
			versionInfo = true
		case "-a", "--about":
			about = true
		case "-h", "--help":
			help++
		case "--list":
			list = true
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
				_, err = term.writeYAML(b)
				return err
			}
		case "--auto":
			auto = true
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
				*bounds, err = parseRange(arg)
				if err != nil {
					return fail(err)
				}
				continue
			}
			if strings.HasPrefix(arg, "--") {
				if arg == "--" {
					continue
				}
				name := strings.ReplaceAll(strings.TrimPrefix(arg, "--"), "_", "-")
				if !knownParser(name) {
					unknown = append(unknown, arg)
					continue
				}
				if parser == "" {
					parser = name
				}
				continue
			}
			if strings.HasPrefix(arg, "-") {
				continue
			}
			if len(unknown) > 0 {
				continue
			}
			if parser != "" {
				// Standard syntax ignores positional words after a named parser.
				continue
			}
			if about || list || versionInfo || shell != "" {
				i = len(args)
				continue
			}
			md.command = args[i:]
			if strings.HasPrefix(arg, "/proc/") {
				parser = "proc"
				if help > 0 {
					i = len(args)
					continue
				}
				if len(md.command) > 1 && (bounds.start != nil || bounds.end != nil) {
					return fail(fmt.Errorf("cannot slice multiple /proc files"))
				}
				var err error
				procFiles, err = readProc(md.command)
				if err != nil {
					return fail(err)
				}
				if len(procFiles) == 1 {
					in = bytes.NewReader(procFiles[0])
				} else {
					slurp = true
				}
				i = len(args)
				continue
			}
			var known bool
			parser, known = jc.CommandParser(args[i:])
			if !known {
				return fail(fmt.Errorf("%q cannot be used with Magic syntax. Use \"go-jc -h\" for help.", arg))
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
					md.status = min(255, max(1, e.ExitCode()))
				} else {
					return fail(err)
				}
			}
			in = bytes.NewReader(b)
			i = len(args)
		}
	}
	if len(unknown) > 0 {
		return fail(fmt.Errorf("Unrecognized option(s): %s. Use \"go-jc -h\" for help.", strings.Join(unknown, ", ")))
	}
	if about {
		if err := encode(aboutData()); err != nil {
			return fail(err)
		}
		return 0
	}
	if help > 0 {
		helpText(out, help, parser)
		return 0
	}
	if versionInfo {
		fmt.Fprintf(out, "go-jc %s, targeting jc %s\n", buildVersion(), jc.ReferenceVersion)
		return 0
	}
	if shell != "" {
		if err := completion(out, shell); err != nil {
			return fail(err)
		}
		return 0
	}
	if list {
		names, err := jc.Parsers()
		if err != nil {
			return fail(err)
		}
		for _, n := range names {
			fmt.Fprintln(out, n)
		}
		return 0
	}
	if parser == "" && !auto {
		return fail(fmt.Errorf("Missing or incorrect arguments. Use \"go-jc -h\" for help."))
	}
	for _, p := range catalog {
		if p.Argument == "--"+parser {
			streaming, allowed = p.Streaming, p.Slurpable
			binary = slices.Contains(p.Tags, "binary")
			break
		}
	}
	if !binary && parser != "" {
		in = &textInput{r: bufio.NewReader(in)}
	}
	if !slurp || allowed {
		platformWarning(parser, warnings)
	}
	in, err := bounds.apply(in)
	if err != nil {
		return fail(err)
	}
	if slurp {
		if !allowed {
			return failure("Slurp option not available with the "+parser+" parser.", "Use \"go-jc -hhh\" to find compatible parsers.")
		}
		rows := []any{}
		if len(procFiles) > 1 {
			md.inputs = md.command
			rows, err = procRows(md.command, procFiles, opts)
			if err != nil {
				return fail(err)
			}
		} else {
			sc := bufio.NewScanner(in)
			sc.Split(splitSlurp)
			sc.Buffer(nil, 64<<20)
			for sc.Scan() {
				s := strings.TrimSpace(sc.Text())
				if meta {
					md.inputs = append(md.inputs, s)
				}
				r, e := jc.Parse(parser, []byte(s), opts...)
				if e != nil {
					return fail(e)
				}
				rows = append(rows, r.Data)
			}
			if err := sc.Err(); err != nil {
				return fail(err)
			}
		}
		var data any = rows
		if meta {
			data = md.applyTo(map[string]any{"result": rows}, parser, true, nil, warn)
		}
		if err := encode(data); err != nil {
			return fail(err)
		}
		return md.status
	}
	if streaming {
		var writeErr error
		if recoverLine {
			opts = append(opts, jc.WithStreamRecovery(func(line string, cause error) error {
				data := map[string]any{}
				success := false
				md.applyTo(data, parser, meta, &success, warn)
				fields := data["_jc_meta"].(map[string]any)
				fields["line"] = strings.TrimRight(line, " \t\r\n")
				fields["error"] = streamMessage(parser, cause)
				writeErr = encode(data)
				return writeErr
			}))
		}
		if err := jc.Stream(ctx, parser, in, func(r jc.Record) error {
			if !recoverLine {
				warnLog(parser, r.Data, warn)
			}
			if recoverLine {
				success := true
				r.Data = md.applyTo(r.Data, parser, meta, &success, warn)
			} else if meta {
				r.Data = md.applyTo(r.Data, parser, true, nil, warn)
			}
			writeErr = encode(r.Data)
			return writeErr
		}, opts...); err != nil {
			if writeErr != nil {
				return fail(err)
			}
			return parseFail(err, true)
		}
		return md.status
	}
	res, err := jc.ParseReader(ctx, parser, in, opts...)
	if err != nil {
		return parseFail(err, false)
	}
	if res.State == jc.Partial {
		if rows, ok := res.Data.([]any); ok {
			for _, r := range rows {
				warnLog(res.Parser, r, warn)
			}
		}
	}
	if meta {
		res.Data = md.applyTo(res.Data, res.Parser, true, nil, warn)
	}
	if err = encode(res.Data); err != nil {
		return fail(err)
	}
	return md.status
}
