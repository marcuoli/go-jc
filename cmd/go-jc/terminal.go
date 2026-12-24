package main

import (
	"bytes"
	"fmt"
	jc "github.com/marcuoli/go-jc"
	"io"
	"os"
	"regexp"
	"strings"
)

func completion(w io.Writer, shell string) error {
	words := strings.Fields("--about --force-color --debug --help --monochrome --meta-out --pretty --quiet --raw --slurp --unbuffer --version --yaml-out --bash-comp --zsh-comp --xonsh-comp --list --auto --strict --variant --platform")
	for _, p := range jc.Catalog() {
		words = append(words, p.Argument)
	}
	list := strings.Join(words, " ")
	var script string
	switch shell {
	case "-B", "--bash-comp":
		script = "complete -W '" + list + "' go-jc\n"
	case "-Z", "--zsh-comp":
		script = "#compdef go-jc\n_arguments '*:option:(" + list + ")'\n"
	default:
		script = "from xonsh.completers.tools import contextual_completer\n@contextual_completer\ndef _go_jc(ctx):\n    cmd = ctx.command\n    if cmd and cmd.args and cmd.args[0].value == 'go-jc':\n        return {s for s in '" + list + "'.split() if s.startswith(cmd.prefix)}\n__xonsh__.completers['go-jc'] = _go_jc\n"
	}
	_, err := io.WriteString(w, script)
	return err
}

type terminal struct {
	io.Writer
	force, mono, tty bool
	colors           [4]string
}

func output(w io.Writer) *terminal {
	t := &terminal{Writer: w, colors: [4]string{"34", "90", "35", "32"}}
	if file, ok := w.(*os.File); ok {
		info, err := file.Stat()
		t.tty = err == nil && info.Mode()&os.ModeCharDevice != 0 && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	}
	if palette := strings.Split(os.Getenv("JC_COLORS"), ","); len(palette) == 4 {
		for i, name := range palette {
			base := 30
			if strings.HasPrefix(name, "bright") {
				base = 90
				name = strings.TrimPrefix(name, "bright")
			}
			for j, c := range strings.Fields("black red green yellow blue magenta cyan white") {
				if name == c {
					t.colors[i] = fmt.Sprint(base + j)
				}
			}
		}
	}
	return t
}

// json.Encoder writes one complete value per call. Match quoted strings
// before numbers so escapes and digits inside strings stay in one token.
var token = regexp.MustCompile("\"(?:[^\"\\\\]|\\\\.)*\"[ \\t]*:?|true|false|null|-?[0-9]+(?:\\.[0-9]+)?(?:[Ee][+-]?[0-9]+)?")

func (t *terminal) Write(p []byte) (int, error) {
	if !t.force && (!t.tty || t.mono) {
		return t.Writer.Write(p)
	}
	data := token.ReplaceAllFunc(p, func(b []byte) []byte {
		i := 1
		switch {
		case b[0] == '"' && b[len(b)-1] == ':':
			i = 0
		case b[0] == '"':
			i = 3
		case b[0] == '-' || b[0] >= '0' && b[0] <= '9':
			i = 2
		}
		return bytes.Join([][]byte{[]byte("\x1b[" + t.colors[i] + "m"), b, []byte("\x1b[0m")}, nil)
	})
	n, err := t.Writer.Write(data)
	if err != nil {
		return 0, err
	}
	if n != len(data) {
		return 0, io.ErrShortWrite
	}
	return len(p), nil
}
