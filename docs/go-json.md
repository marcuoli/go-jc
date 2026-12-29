# Go 1.27.5 and JSON compatibility (issue #1)

Use Go 1.27.5 for this candidate. The [Go release history](https://go.dev/doc/devel/release#go1.27.5)
and [download feed](https://go.dev/dl/?mode=json) identify the stable patch.
The module directive sets the minimum compiler. Select the exact patch separately
for qualification. No dependency versions change.

## Decision

Keep encoding/json for the SDK and CLI. [Go 1.27](https://go.dev/doc/go1.27#jsonv2)
provides encoding/json/v2 and uses its implementation behind the compatibility
API by default. Switching imports would select different semantics.
No experiment override is needed. This assessment compares documented defaults
and source contracts. It does not report a differential test run.

| Contract | Existing behavior | Risk with direct v2 defaults |
| --- | --- | --- |
| Result.Decode in jc.go | Round trips through JSON with UseNumber. Missing fields leave existing values intact. Null clears pointers. Struct names accept case variants. | Exact matching can silently leave fields unset. Preserve json.Number for interface destinations and verify typed destinations separately. |
| CLI JSON and streaming records | Sorted map keys, newline per Encode, optional indentation and HTML escaping disabled on the main encoder. Terminal formatting consumes complete values. | Map order is unspecified. Preserve byte ordering, escaping, indentation and record boundaries explicitly. |
| Catalog and SDK values | Nil array-encoded slices and object-encoded maps encode as null. Their empty counterparts encode as [] and {}. Byte slices encode as base64 strings when non-nil. Hidden and Deprecated omit false. | Those nil collections default to empty arrays or objects. The new omitempty rule retains false and numeric zero. |
| Embedded JSON in strings.go and nmcli.go | Duplicate object keys can overwrite or merge. Invalid UTF-8 is replaced. | Rejection can change parser fallback, diagnostics and recovery. These inputs and embedded catalogs are JSON, with no configuration comment preprocessing. |
| Caller-provided types | Marshal and decode can invoke custom methods and return errors to SDK callers. | Pointer method dispatch and error wrapping can change. Check addressable values, map elements, errors.As and failure boundaries. |

The registry generator snapshots YAML into ZIP. It does not generate JSON.
Platform console selection does not select a JSON implementation. Embedded
catalog files are read-only inputs. No separate mutable JSON store was identified.

## Revisit before changing the API

Run both implementations against the same SDK, CLI and stream fixtures.
Keep the existing reference decoders independent. Compare golden bytes as well
as decoded values because semantic comparison can hide order or escaping changes.
Include the catalog_test.go integer 9007199254740993, zero, absent, null and
empty values, case variants, duplicate keys, malformed UTF-8, custom methods
and recovery after errors. Require matching consumer results or a documented
and approved contract change. Measure allocations and throughput separately
before making performance claims.
