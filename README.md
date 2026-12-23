# go-jc

Pure Go SDK and CLI for parsing captured command output, configuration files and logs.
This development version targets [jc 1.27.0](https://github.com/kellyjonbrazil/jc/releases/tag/v1.27.0).
Compatibility is partial. The [reference inventory](docs/parsers.txt) lists the target names.
All 208 names have a synthetic example. **Full compatibility is still open.**
Use `jc.Catalog()` for upstream metadata and `jc.CommandParser(argv)` to resolve a
known command without executing it. Use the dashed spelling from the argument
field, removing the leading `--`.

## Read an archive entry

```go
import (
    "context"
    "io"

    jc "github.com/marcuoli/go-jc"
)

func readServices(ctx context.Context, entry io.Reader) (jc.Result, error) {
    return jc.ParseReader(ctx, "tnsnames", entry, jc.WithMaxBytes(8<<20))
}
```

The SDK leaves the reader open. It records Oracle Net IFILE references without following
them. ParseReader buffers up to 64 MiB by default and checks cancellation between
reads. Callers control cancellation of blocked I/O. Inspect the error before consuming
Data. Use WithRaw(true) for unconverted fields. Returned values can include json.Number.

For long input, call `jc.Stream(ctx, "syslog-bsd-s", reader, consume)` with
`consume func(jc.Record) error`. Returning an error stops delivery. Use Stream
for the 21 catalog entries marked Streaming. Use WithStrict(true) to reject
unrecognized log records. The default buffered log readers report Partial
and retain line diagnostics for those records.

Use Result.Decode to project data into your own struct. The parsers/df
package exposes typed filesystem records with pointers for optional numbers.
For interface counters, use `parsers/ifconfig.ParseReader(ctx, entry, 8<<20)`.
This preserves missing counters as nil and accepts multiple addresses per interface.

## CLI

```sh
go build ./cmd/go-jc
df -h | ./go-jc --df -p
./go-jc --tnsnames < tnsnames.ora
./go-jc --csv-s < data.csv
./go-jc -s --semver < versions.txt
./go-jc --yaml < data.yml
./go-jc -y --env < environment.txt
./go-jc --about
./go-jc --list
```

Only the CLI command form runs a program. Its prefix must match the catalog.
Arguments can have side effects. Never pass untrusted archives as command arguments.
Use named parsers for known captures.
Automatic detection uses the embedded [jsonize](https://github.com/nao1215/jsonize)
registry. Its additional commands appear in --list and may produce their own schemas.
The SDK supports custom parsers through NewRegistry. It does not load Python plugins.
Platform layouts, error recovery, terminal formatting, completions and full CLI
compatibility remain under investigation in issue #1.

## Verification

Run `go test ./...` and `go vet ./...`. For differential tests, install jc==1.27.0
in an isolated Python environment and set JC_REFERENCE_PYTHON to its interpreter.
Run `go test -count=1 -run TestReference -v`. Tests compare synthetic captures in
raw and processed modes. Python is only used for these optional checks.
Set JC_REFERENCE_CLI to a compiled go-jc executable to compare each CLI result
with the SDK in the same run.

For a broader diagnostic check, set JC_REFERENCE_ZIP to the upstream
[v1.27.0 archive](https://github.com/kellyjonbrazil/jc/archive/refs/tags/v1.27.0.zip)
and run `go test -count=1 -v -run TestUpstreamPairs`. This optional suite currently
fails. It checks same-stem .out and .json pairs referenced by standard parser
tests. It does not reproduce individual Python test options or normalization.
The first expanded screen after filesystem and memory fixes matched 165 of 1,063
pairs, including all 15 df and 9 free examples. Verify each input layout before
using results for automated decisions.
