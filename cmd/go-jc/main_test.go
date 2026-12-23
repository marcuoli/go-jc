package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCLI(t *testing.T) {
	for _, tc := range []struct {
		args            []string
		input, expected string
		status          int
	}{
		{[]string{"--env", "-r"}, "A=x\n", "{\"A\":\"x\"}\n", 0},
		{[]string{"--csv-s"}, "a,b\n1,2\n3,4\n", "{\"a\":\"1\",\"b\":\"2\"}\n{\"a\":\"3\",\"b\":\"4\"}\n", 0},
		{[]string{"--unknown-parser"}, "x", "", 100},
	} {
		var out, stderr bytes.Buffer
		status := run(tc.args, strings.NewReader(tc.input), &out, &stderr)
		if status != tc.status || out.String() != tc.expected {
			t.Errorf("%v: status %d output %q stderr %q", tc.args, status, out.String(), stderr.String())
		}
	}
}
