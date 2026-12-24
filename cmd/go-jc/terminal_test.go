package main

import (
	"strings"
	"testing"
)

func TestTerminal(t *testing.T) {
	t.Setenv("JC_COLORS", "red,default,default,green")
	for _, tc := range []struct{ arg, match string }{
		{"-Cy", "\x1b[31m\"A\""}, {"-hv", "go-jc [START:END]"}, {"-mC", "\x1b[31m\"A\":"}, {"-B", "-F _go_jc"}, {"--zsh-comp", "#compdef go-jc"}, {"-X", "contextual_completer"}, {"-hh", "streaming="},
	} {
		var out, diag strings.Builder
		if run([]string{"--env", "-r", tc.arg}, strings.NewReader("A=value\n"), &out, &diag) != 0 || !strings.Contains(out.String(), tc.match) {
			t.Errorf("%s output missing %q: %s", tc.arg, tc.match, diag.String())
		}
	}
	var out, diag strings.Builder
	if run([]string{"-dd", "--unknown"}, strings.NewReader("x"), &out, &diag) != 100 || !strings.Contains(diag.String(), "error=") {
		t.Fatal(diag.String())
	}
}
