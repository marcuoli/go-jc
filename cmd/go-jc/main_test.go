package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCommandLimit(t *testing.T) {
	if os.Getenv("GO_JC_TEST_CHILD") == "1" {
		_, _ = os.Stdout.WriteString("12345")
		os.Exit(0)
	}
	for _, limit := range []int64{4, 5} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestCommandLimit$")
		cmd.Env = append(os.Environ(), "GO_JC_TEST_CHILD=1")
		b, err := captureCommand(cmd, limit)
		if cmd.ProcessState == nil || (limit == 4 && (err == nil || b != nil)) || (limit == 5 && (err != nil || string(b) != "12345")) {
			t.Fatalf("limit %d: %q %v", limit, b, err)
		}
	}
}

func TestCLI(t *testing.T) {
	previous := version
	version = "v0.1.0-alpha.1"
	t.Cleanup(func() { version = previous })
	for _, tc := range []struct {
		args            []string
		input, expected string
		status          int
	}{
		{[]string{"--version"}, "", "go-jc v0.1.0-alpha.1, targeting jc 1.27.0\n", 0},
		{[]string{"--yaml"}, "foo: 1\n", "[{\"foo\":1}]\n", 0},
		{[]string{"--env", "-rp"}, "A=x\n", "{\n  \"A\": \"x\"\n}\n", 0},
		{[]string{"--env", "-ry"}, "A=x\n", "---\n\"A\": \"x\"\n", 0},
		{[]string{"--env", "-r"}, "A=x\n", "{\"A\":\"x\"}\n", 0},
		{[]string{"--csv-s"}, "a,b\n1,2\n3,4\n", "{\"a\":\"1\",\"b\":\"2\"}\n{\"a\":\"3\",\"b\":\"4\"}\n", 0},
		{[]string{"--csv-s"}, "a,b\n1\n2,3,4\n", "{\"a\":\"1\",\"b\":null}\n{\"a\":\"2\",\"b\":\"3\",\"null\":[\"4\"]}\n", 0},
		{[]string{"--tsv-ih"}, "1\t2\n3\n", "[{\"c0\":\"1\",\"c1\":\"2\"},{\"c0\":\"3\"}]\n", 0},
		{[]string{"--unknown-parser"}, "x", "", 100},
		{[]string{"--csv-s", "-qq"}, "unparsable\nok\n", "{\"_jc_meta\":{\"success\":true},\"unparsable\":\"ok\"}\n", 0},
		{[]string{"1:2", "--env"}, "A=1\nB=2\nC=3\n", "[{\"name\":\"B\",\"value\":\"2\"}]\n", 0},
		{[]string{"-1:", "--env", "-r"}, "A=1\nB=2\nC=3", "{\"C\":\"3\"}\n", 0},
		{[]string{"--syslog-s", "-qq"}, "abc\n", "{\"_jc_meta\":{\"error\":\"ParseError: Not syslog data\",\"line\":\"abc\",\"success\":false}}\n", 0},
	} {
		var out, stderr bytes.Buffer
		status := run(tc.args, strings.NewReader(tc.input), &out, &stderr)
		if status != tc.status || out.String() != tc.expected {
			t.Errorf("%v: status %d output %q stderr %q", tc.args, status, out.String(), stderr.String())
		}
	}
}
