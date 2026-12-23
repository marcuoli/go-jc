# go-jc

Pure Go SDK and CLI for parsing captured command output, configuration files and logs.
This development version targets [jc 1.27.0](https://github.com/kellyjonbrazil/jc/releases/tag/v1.27.0).
Compatibility is partial. The [reference inventory](docs/parsers.txt) lists the target names.
Run `go test -v -run TestInventory` for missing registrations.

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
`consume func(jc.Record) error`. Returning an error stops delivery. Streaming currently
covers CSV and TSV with or without headers, CLF, CEF, both syslog readers,
traceroute, mailbox and Git log records. Use WithStrict(true) to reject
unrecognized log records. The default buffered log readers report Partial
and retain line diagnostics for those records.

Use Result.Decode to project data into your own struct. The parsers/df
package exposes typed filesystem records with pointers for optional numbers.

## CLI

```sh
go build ./cmd/go-jc
df -h | ./go-jc --df -p
./go-jc --tnsnames < tnsnames.ora
./go-jc --csv-s < data.csv
./go-jc --list
```

Only the CLI command form runs a program. Use named parsers for known captures.
Automatic detection uses the embedded [jsonize](https://github.com/nao1215/jsonize)
registry. Its additional commands appear in --list and may produce their own schemas.
The current GNU df adapter covers the tested human-readable layout.
Native readers also support a subset of upstream input variants. Advanced CLI flags,
cross-platform qualification and complete diagnostic parity are ongoing in issue #1.

## Verification

Run `go test ./...` and `go vet ./...`. For differential tests, install jc==1.27.0
in an isolated Python environment and set JC_REFERENCE_PYTHON to its interpreter.
Run `go test -count=1 -run TestReference -v`. Tests compare synthetic captures in
raw and processed modes. Python is only used for these optional checks.
