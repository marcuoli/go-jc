package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

func completion(w io.Writer, shell string) error {
	flags := "-a -B -C -d -dd -h -hh -hhh -m -M -p -q -qq -r -s -u -v -X -y -Z --about --force-color --debug --help --monochrome --meta-out --pretty --quiet --raw --slurp --unbuffer --version --yaml-out --bash-comp --zsh-comp --xonsh-comp --list --auto --strict --variant --platform"
	words := strings.Fields(flags)
	safe := regexp.MustCompile("^[a-zA-Z0-9_./+-]+$")
	for _, p := range catalog {
		if p.Deprecated {
			continue
		}
		words = append(words, p.Argument)
		for _, cmd := range p.Commands {
			if f := strings.Fields(cmd); len(f) > 0 && safe.MatchString(f[0]) {
				words = append(words, f[0])
			}
		}
	}
	slices.Sort(words)
	list := strings.Join(slices.Compact(words), " ")
	var script string
	switch shell {
	case "-B", "--bash-comp":
		script = `_go_jc() {
    local choices='@list' i word
    for ((i=1;i<COMP_CWORD;i++)); do
        word=${COMP_WORDS[i]}
        case "$word" in
            --variant|--platform) ((i+=1)) ;;
            --*) case " @flags " in *" $word "*) ;; *) choices='@flags' ;; esac ;;
            -*) ;;
            *) COMPREPLY=(); return ;;
        esac
    done
    COMPREPLY=()
    while IFS= read -r word; do
        COMPREPLY+=("$word")
    done < <(compgen -W "$choices" -- "${COMP_WORDS[COMP_CWORD]}")
}
complete -o default -F _go_jc go-jc
`
	case "-Z", "--zsh-comp":
		script = `#compdef go-jc
_go_jc() {
    local -a choices
    local word
    choices=(@list)
    for word in "${words[@]:1:$((CURRENT-2))}"; do
        case "$word" in
            --*) case " @flags " in *" $word "*) ;; *) choices=(@flags) ;; esac ;;
            -*) ;;
            *) _files; return ;;
        esac
    done
    compadd -- "${choices[@]}" || _files
}
if [[ $ZSH_EVAL_CONTEXT == *:file ]]; then
    compdef _go_jc go-jc
else
    _go_jc
fi
`
	default:
		script = `from xonsh.completers.tools import contextual_completer
@contextual_completer
def _go_jc(ctx):
    cmd = ctx.command
    if not cmd or not cmd.args or cmd.args[0].value != 'go-jc':
        return
    flags = '@flags'.split()
    choices = '@list'.split()
    for arg in cmd.args[1:cmd.arg_index]:
        if not arg.value.startswith('-'):
            return
        if arg.value.startswith('--') and arg.value not in flags:
            choices = flags
    return {s for s in choices if s.startswith(cmd.prefix)}
__xonsh__.completers['go-jc'] = _go_jc
`
	}
	script = strings.NewReplacer("@flags", flags, "@list", list).Replace(script)
	_, err := io.WriteString(w, script)
	return err
}

type terminal struct {
	io.Writer
	force, mono, tty bool
	colors           [4]string
	restore          func()
}

func output(w io.Writer) *terminal {
	t := &terminal{Writer: w, restore: func() {}, colors: [4]string{"34", "90", "35", "32"}}
	if file, ok := w.(*os.File); ok {
		t.tty, t.restore = consoleMode(file)
		t.tty = t.tty && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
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

var controls = regexp.MustCompile("[\\x7f-\\x9f]")

func (t *terminal) Write(p []byte) (int, error) {
	size := len(p)
	p = controls.ReplaceAllFunc(p, func(b []byte) []byte { r, _ := utf8.DecodeRune(b); return fmt.Appendf(nil, "\\u%04x", r) })
	if !t.force && (!t.tty || t.mono) {
		n, err := t.Writer.Write(p)
		if err != nil {
			return 0, err
		}
		if n != len(p) {
			return 0, io.ErrShortWrite
		}
		return size, nil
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
	return size, nil
}

var yamlKey = regexp.MustCompile(`(?m)^([ -]*)("(?:[^"\\]|\\.)*"|[^:\n]+):([ \n]|$)`)

func (t *terminal) writeYAML(b []byte) (int, error) {
	if t.force || t.tty && !t.mono {
		b = yamlKey.ReplaceAll(b, []byte("${1}\x1b["+t.colors[0]+"m${2}\x1b[0m:${3}"))
	}
	return t.Writer.Write(append([]byte("---\n"), b...))
}
