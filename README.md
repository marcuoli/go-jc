# go-jc

Pure Go SDK and CLI for parsing captured command output, configuration files and logs.
This development version targets [jc 1.27.0](https://github.com/kellyjonbrazil/jc/releases/tag/v1.27.0).
All 208 [catalog entries](docs/parsers.txt) have raw and processed comparison tests.
The pinned fixture suite passes. Compatibility outside the tested inputs remains
under review in issue #1.
Use `jc.ExtendedCatalog()` for the 53 additional Linux proc parsers and two
deprecated airport parsers. For example, `jc.Parse("proc-pid-stat", data)`
uses a known layout and `jc.Parse("proc", data)` detects the layout.
Use `jc.Catalog()` for the default upstream metadata and `jc.CommandParser(argv)` to resolve a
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
For wall-clock timestamps, pass `jc.WithLocation(loc)` with the capture host's
time zone from `time.LoadLocation`. The default is the local time zone.
TOML and plist dictionary timestamps use the nearest whole second, with ties
rounded to even. A generated `_iso` field never replaces a document field.
CSV streams sample up to 100 physical lines before emitting records. Use TSV
when the separator must be a tab.

For long input, call `jc.Stream(ctx, "syslog-bsd-s", reader, consume)` with
`consume func(jc.Record) error`. Returning an error stops delivery. Use Stream
for the 21 catalog entries marked Streaming. Individual CSV records and top
snapshots can still be large. Bound untrusted input at the reader. Use WithStrict(true) to reject
unrecognized log records. The default buffered log readers report Partial
and retain line diagnostics for those records.

Use Result.Decode to project data into your own struct. The parsers/df
package exposes typed filesystem records with pointers for optional numbers.
For interface counters, use `parsers/ifconfig.ParseReader(ctx, entry, 8<<20)`.
This preserves missing counters as nil and accepts multiple addresses per interface.

## CLI

Install the preview CLI with `go install github.com/marcuoli/go-jc/cmd/go-jc@v0.1.0-alpha.1`.
For the SDK, use `go get github.com/marcuoli/go-jc@v0.1.0-alpha.1`.
The API may change before stable release.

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
./go-jc -B > go-jc.bash
```

Only the CLI command form runs a program. It stops the child if stdout exceeds
64 MiB. Pipe longer captures to a streaming parser. The command prefix must match the catalog.
Arguments can have side effects. Never pass untrusted archives as command arguments.
Use named parsers for known captures.
Use `--auto` for automatic detection through the embedded [jsonize](https://github.com/nao1215/jsonize)
registry. The runtime data snapshot in `registry.zip` contains the upstream manifest
and parser definitions. Run `go generate .` after updating jsonize. The tests
verify every file against the selected module. Additional commands appear in
--list and may produce their own schemas.
The SDK supports custom parsers through NewRegistry. It does not load Python plugins.
Use `-C` to force ANSI colors for JSON or YAML, `-m` for monochrome and `-d` or `-dd`
for diagnostics. Generate completion scripts with `-B` (Bash), `-Z` (Zsh) or
`-X` (Xonsh). The scripts suggest options, parser names and command prefixes.
Load the script in the interactive shell where you want completion.

| Shell | Setup |
| --- | --- |
| Bash | `source <(go-jc -B)` |
| Zsh | Run `autoload -Uz compinit && compinit`, then `source <(go-jc -Z)` |
| Xonsh | Run `go-jc -X > go-jc.xsh`, then `source go-jc.xsh` |

Help narrows suggestions to parsers. About mode offers output modifiers.
After a command, further completion depends on the shell and its installed
command definitions. Use `-hh` to see the
extended catalog or `-hhh` to list parsers by category.

The following examples use the development branch. On Linux, the CLI can
read one or more paths under /proc directly. It rejects traversal and limits
the combined input to 64 MiB.

```sh
go-jc -M /proc/uptime /proc/loadavg
go-jc -sM --semver < versions.txt
go-jc -qq --ls-s < listing.txt
```

`-M` adds parser and slice metadata. With `-sM`, the result and input list
share one envelope. `-q` suppresses warnings. `-qq` also reports recoverable
stream errors in `_jc_meta` and continues at the next record or sample.
For SDK callers, `jc.WithStreamRecovery(func(line string, cause error) error)`
receives rejected records in order. Return nil to continue or an error to
stop. When a new top header triggers an error for the preceding sample,
`line` identifies the triggering header as in jc. Use `errors.As` with
`*jc.SampleError` to obtain the rejected sample’s own `Header`.
Strict mode, I/O failures and consumer errors stop the stream.
The CLI converts non-finite YAML and TOML numbers to null. SDK callers can
opt in with `jc.WithNullNonFinite(true)`. The default SDK behavior rejects them.

The CLI writes records directly, so `-u` needs no extra buffering change.
Warnings use the upstream platform lists and can be suppressed with `-q`.
Diagnostics escape control characters and respect `COLUMNS`. Tests compare
wording after accounting for line wrapping and the `go-jc` program name.
Debug output describes Go errors. Python traceback frames and third-party
shell configuration are specific to their respective environments.

Run `python3 cmd/go-jc/testdata/shells.py` on Linux with a trusted `go-jc`
binary on PATH, Bash, Zsh and Xonsh installed. The optional test sends Tab
keystrokes through pseudo-terminals using temporary home directories.

## Verification

Run `go test ./...` and `go vet ./...`. For differential tests, install jc==1.27.0
in an isolated Python environment and set JC_REFERENCE_PYTHON to its interpreter.
Run `go test -count=1 -run TestReference -v`. Tests compare synthetic captures in
raw and processed modes. Python is only used for these optional checks.
Set JC_REFERENCE_CLI to a compiled go-jc executable to compare each CLI result
with the SDK in the same run.

Set JC_REFERENCE_ZIP to the unmodified upstream
[v1.27.0 archive](https://github.com/kellyjonbrazil/jc/archive/refs/tags/v1.27.0.zip)
and run `go test -count=1 -v -run 'TestUpstreamPairs|TestReference|TestProcReference' ./...`
with both reference variables set.

- The buffered suite compares decoded JSON for 1,273 parser/input combinations
  across 1,265 distinct input paths, including the deprecated airport parsers.
  Some inputs exercise multiple parsers. Four amixer cases also check separate
  processed output. Selected wall-clock captures use America/Los_Angeles.
  With Python enabled, the suite also asks jc for raw output for all 1,273
  combinations. The two processes must use the same local time zone.
- Another 152 buffered cases compare raw and processed results for inputs
  outside the paired suite, including calendars, configuration files, binary
  plists, certificates, requests and revocation lists. The comparison checks
  whether both implementations reject unsupported input or data that cannot
  be represented in JSON. It does not compare exception text.
  X.509 output describes the captured data. Parsing a certificate does not
  verify its signature, trust chain or validity.
- The streaming suite compares 313 captures in both modes across all 21 parsers
  against the installed reference. It repeats both modes with recovery and
  compares the order of successful records and rejected lines. Error wording
  and records emitted before an unrecovered failure can differ.
- The extended proc suite compares 221 parser/input combinations in both
  modes, including direct selection, detection, empty inputs and kernel arguments.
- CLI comparisons check decoded output and exit status for options, slices,
  metadata, slurp, non-finite values and malformed input across all 21 streams.
- The synthetic suite covers all 208 catalog names. These checks do not exercise every option or input variant.
