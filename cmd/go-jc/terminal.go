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
	var parsers []string
	safe := regexp.MustCompile("^[a-zA-Z0-9_./+-]+$")
	for _, p := range catalog {
		if p.Deprecated {
			continue
		}
		parsers = append(parsers, p.Argument)
		words = append(words, p.Argument)
		for _, cmd := range p.Commands {
			if f := strings.Fields(cmd); len(f) > 0 && safe.MatchString(f[0]) {
				words = append(words, f[0])
			}
		}
	}
	slices.Sort(words)
	list := strings.Join(slices.Compact(words), " ")
	// Bash and Zsh share the same argument scan. Only catalog literals
	// become completion candidates. User words are never evaluated.
	const scan = `
    local word choices='@list' skip=0 help=0 parser=0 special=0 about=0 offset=0
    for word in "$@"; do
        ((offset+=1))
        if ((skip)); then skip=0; continue; fi
        case "$word" in
            --variant|--platform) skip=1 ;;
            --about|-a) about=1 ;;
            --help|-h|-hh|-hhh) help=1 ;;
            --version|-v|--bash-comp|-B|--zsh-comp|-Z|--xonsh-comp|-X|--list) special=1 ;;
            --*) case " @parsers " in *" $word "*) parser=1 ;; esac ;;
            -*|*:* ) ;;
            *) @delegate ;;
        esac
    done
    if ((skip)); then return 0
    elif ((about)); then choices='--pretty -p --yaml-out -y --monochrome -m --force-color -C'
    elif ((help && parser)); then return 0
    elif ((help)); then choices='@parsers'
    elif ((special)); then return 0
    elif ((parser)); then choices='@modifiers'
    fi
`
	var script string
	switch shell {
	case "-B", "--bash-comp":
		script = `_go_jc() {
    COMPREPLY=()
    set -- "${COMP_WORDS[@]:1:$((COMP_CWORD-1))}"
    @scan
    if [[ ${COMP_WORDS[COMP_CWORD]} == /pr* ]]; then
        if declare -F _filedir >/dev/null; then local cur=${COMP_WORDS[COMP_CWORD]}; _filedir
        else compopt -o default 2>/dev/null || true; fi
        return 0
    fi
    while IFS= read -r word; do
        COMPREPLY+=("$word")
    done < <(compgen -W "$choices" -- "${COMP_WORDS[COMP_CWORD]}")
}
complete -F _go_jc go-jc
`
	case "-Z", "--zsh-comp":
		script = `#compdef go-jc
_go_jc() {
    set -- "${words[@]:1:$((CURRENT-2))}"
    @scan
    if [[ ${words[CURRENT]} == /pr* ]]; then _files; return; fi
    compadd -- ${=choices}
}
if [[ $ZSH_EVAL_CONTEXT == *:file || $ZSH_EVAL_CONTEXT == *:eval ]]; then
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
    seen = set()
    skip = False
    for arg in cmd.args[1:cmd.arg_index]:
        if skip:
            skip = False
        elif arg.value in ('--platform', '--variant'):
            skip = True
        elif arg.value.startswith('-'):
            seen.add(arg.value)
        elif ':' not in arg.value:
            return
    parsers = set('@parsers'.split())
    if skip or cmd.prefix.startswith('/pr'):
        return
    if seen.intersection(('--about', '-a')):
        choices = '--pretty -p --yaml-out -y --monochrome -m --force-color -C'.split()
    elif seen.intersection(('--help', '-h', '-hh', '-hhh')):
        choices = () if seen & parsers else parsers
    elif seen.intersection('--version -v --bash-comp -B --zsh-comp -Z --xonsh-comp -X --list'.split()):
        choices = ()
    elif seen & parsers:
        choices = '@modifiers'.split()
    else:
        choices = '@list'.split()
    return {s for s in choices if s.startswith(cmd.prefix)}
__xonsh__.completers['go-jc'] = _go_jc
if hasattr(__xonsh__.completers, 'move_to_end'):
    __xonsh__.completers.move_to_end('go-jc', last=False)
`
	}
	delegate := `if declare -F _command_offset >/dev/null; then _command_offset "$offset"; else compopt -o default 2>/dev/null || true; fi; return 0`
	if shell == "-Z" || shell == "--zsh-comp" {
		delegate = `shift offset words; ((CURRENT-=offset)); _normal; return`
	}
	script = strings.Replace(script, "@scan", scan, 1)
	script = strings.NewReplacer("@delegate", delegate, "@modifiers", "--force-color -C --debug -d --monochrome -m --meta-out -M --pretty -p --quiet -q --raw -r --slurp -s --unbuffer -u --yaml-out -y --help -h", "@parsers", strings.Join(parsers, " "), "@list", list).Replace(script)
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
