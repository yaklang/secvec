# SecVec integration and evaluation guide

[Quick start and upgrade guide](../README.md) · [Examples](../examples/README.md) · [Feature index](DIMENSIONS.md)

These notes cover the lower-level entry points in this checkout. Run shell commands from the repository root. Go fragments use the package name `secvec`. The [standalone examples](../examples) include imports, initialization and cleanup.

| Task | Start here |
| --- | --- |
| Inspect documents and context | [Payloads](#detecting-a-payload-without-http-context) |
| Choose K from bounded candidates | [HTTP regions](#http-region-selection) |
| Apply a frozen site profile | [Context and anomalies](#inspecting-http-context-and-site-anomalies) |
| Classify application workloads | [Business types](#classifying-business-types) |
| Distinguish a name from a value | [Field roles](#tiered-http-decisions-and-cookie-values) |
| Check coverage and resolve reviews | [Screening](#screening-http-traffic) · [Review](#resolving-http-reviews-inline) |
| Integrate with a gateway | [Shadow advice](#evaluating-a-shadow-policy) · [Workers](#bounded-shadow-workers) |
| Track changes privately | [Telemetry](#private-aggregate-telemetry-and-offline-load-tests) · [Feedback](#learning-from-private-http-feedback) |
| Plan a benchmark | [Closed and fixed-rate loads](#worker-scaling-and-fixed-arrivals) · [Offline replay](#replaying-the-offline-benchmarks) |
| Adapt a local model | [Training and calibration](#reviewed-training-and-calibration) |

## Features and models

The 64, 128 and 256 dimensional vector types share their initial coordinates. Independent block normalization lets `p4.To2x()` and `p2.ToPVec()` recover a smaller representation of the same observation. Zero-padding leaves unobserved dimensions empty. It cannot reconstruct missing transport measurements. See the [dimension tables](DIMENSIONS.md) for the morphology, family, genre, HTTP context, syntax spectrum and sketch coordinates.

The payload model combines a neural classifier, a tree ensemble and prototypes. `Model.Downgrade(64)` can produce a smaller model without training again. A changed dimension can change predictions. Evaluate it under a separate model identity. A 256d wire model uses transport features and is ineligible for `DetectPayload`.

For clustering and explanations, start with [vector tiers](../examples/01_explain_tiers) and [flow analysis](../examples/03_http_and_wire_pipeline). For host-level aggregation, [EdgeGuard](../edge_guard.go) maintains independent state. Keep its deployment policy separate from the HTTP detector. The [v0.2.12 reference](https://github.com/yaklang/secvec/blob/v0.2.12/README.md#algorithm--architecture) preserves earlier research and historical microbenchmarks.

### Migrating public structs

Use keyed fields when constructing these public values. The compiler can then apply zero defaults to observations introduced after v0.2.12. Revisit fixed-width encodings of Go memory and golden snapshots. The model serialization format is separate.

| Type | Additional v0.3.0–v0.3.5 fields |
| --- | --- |
| `PayloadDetection` / `DetectionResult` | `SerializedContent` (`HasSerializedContent()`, `SerializedFormats()`) |
| `HTTPScanStats` | `UnfoldedHeaders`, `UnfoldedBytes`, `JSONRecordBreaks`, `Base64JSONBytes`, `JSONSingleQuoted`, `JSONBareKeys`, `Smuggling`, `TrustHeaders`, `TrustHeaderCount`, `SmuggledRequests`, `GraphQLFlags`, `XMLFlags`, `GhostBits` (including `HTTPGhostBitsNullTrunc` & `HTTPGhostBitsProximityCluster`), `SerializedContent`, `DeclaredCodingMismatches`, `HPPMergedGroups`, `ProtoSkippedBinaryBlobs`, `OmittedSentinelBytes`, `PaddingBypassHits`, `SentinelCapped` |
| `HTTPFramingOptions` (regions) | `UntrustedClientIPHeaders`, `RecoverPlaintextCoding` |
| `HTTPSourceMap` | `Base64JSONBytes` |
| `InnerProjection` | `RawXMLAttributes` |
| `InnerTrack` | `Carriers` |
| `StructureProjection` | `XMLContent`, `SQLRelations`, `HTMLAttributes`, `ResourceLinks`, `Resources`, `Sequence`, `Field`, `Markup`, `Script`, `SQLRoles`, `Footprint` |
| `TrackStructure` | `SQL` |
| `HTTPFieldTrace` (regions) | `PositionRole`, `Unfolded` |
| `HTTPStructureOptions` (regions) | `VisitInterpretation` |

The [HTTP example](../examples/07_http/main.go) uses a keyed options struct and an owned result. Any observation callback must obey its own lifetime contract. Do not copy a worker after use or share a workspace between concurrent calls.

## Detection APIs

Use Go 1.22.12 or newer. Both CGO and Pure Go builds support the examples. The advanced request detector, region selection, shadow, telemetry adapters and HTTP semantic scoring require `-tags minirehs_regions`. Add `secvec_training` for the training-only exporters. The embedded HTTP detector and the optional external semantic rankers have different model requirements.

### Detecting a payload without HTTP context

Use `DetectPayload` on a 64d or 128d payload model for one decision over
arbitrary bytes. Existing embedding and prediction APIs remain available.

```go
model, err := secvec.DefaultPayloadModel()
if err != nil {
    return err
}
r, err := model.DetectPayload(raw)
if err != nil {
    return err
}
if r.Alert && r.Evidence.Localized {
    e := r.Evidence
    fmt.Println(r.Family, r.Risk, e.ByteStart, e.ByteEnd, e.Decoded)
}
```

Check `Incomplete` and `Review` before allowing a non-alert. Empty input
requires review. `Risk` measures evidence strength on a 0–1 scale.
`Prediction` describes the winning segment. Use `Alert` and `Family` for
the document verdict. Offsets refer to the original bytes, start inclusive
and end exclusive. A span without `Localized` covers the winning segment.

`PayloadFromBinary` indicates that the only supporting primitive came
from a control-byte heuristic in an opaque region. The original prediction
is still available. The scan covers the supplied bytes. It does not unpack
archives, decompress payloads or attest to the safety of their contents.

The detector partitions the document at syntax boundaries and runs Ragel
once per disjoint segment. It accounts for all bytes, including repeated
and binary content. The legacy lexical classifier can sample up to 96
positions per segment. Evidence chains do not cross segment boundaries.
The short-input context model has its own schema and training inputs.
See [the offline trainer](../cmd/secvec-payload-context/fit.py) and
[its versioned input hashes](../cmd/secvec-payload-context/v1.json).

For short, single-segment text the detector can associate a lexical
match with its role in a source excerpt, a reference inside prose or
a local variable inside a template. These checks use the scanned
coordinates and require the matching delimiters. The original
`Prediction` stays available on a contextual pass. Partial matches
and independent evidence still go through the ordinary detector.

### Inspecting content while detecting attacks

`EmbedContent(raw)` returns a 96-coordinate `ContentVector` for a
nonempty region. To inspect a document during detection, subscribe to
the segments already scanned by the model.

```go
r, err := model.DetectPayloadWithContent(raw, secvec.ContentCompact,
    func(offset int, p secvec.ContentProfile) {
        scores, err := p.Vector.Scores()
        if err == nil {
            fmt.Println(offset, p.Bytes, p.Shape, scores[secvec.ContentSource])
        }
    })
if err != nil {
    return err
}
fmt.Println(r.Alert, r.Review, r.Incomplete)
```

`ContentCompact` projects existing counters and syntax matches.
`ContentDetailed` collects additional script, word, punctuation,
window and decoding statistics. Both modes use the same 63 classifier
inputs. The independent heads can report overlapping genres. Their
strengths depend on the training distribution and carry no permission
to pass. A quoted path in prose and an assertion in code require
additional structural checks before they can explain a lexical match.
The legacy embedding, classifier and model formats remain unchanged.
The [offline training tool](../cmd/secvec-content-audit/fit.py) verifies
input digests, partition boundaries and upstream exclusion records.
`Scores()` uses `ContentV2`. Use `ScoresAt(secvec.ContentV1)` to reproduce
the original classifier on the same vector. The [content](../cmd/secvec-content-audit/fit.py)
and [payload context](../cmd/secvec-payload-context/fit.py) tools support
`--verify-v1` and `--verify-v2` with the corresponding private inputs.

### Optional HTTP field scoring

The independent HTTP classifier uses the first 120 dimensions of the request-only
`HTTPParamVector`. Existing payload, request, response, traffic and wire models
keep their own schemas. `AnalyzeHTTP` and `AnalyzeFullStack` retain their original
behavior. To opt in, load the field model once and reuse it across goroutines.

```go
fields, err := secvec.DefaultHTTPParamModel()
if err != nil {
    return err
}
report := engine.AnalyzeHTTPWithParamModel(request, response, meta, fields)
for i, prediction := range report.Fields {
    param := report.Legacy.Dissection.Params[i]
    fmt.Println(param.Location, param.Name, prediction.Score, prediction.IsAttack)
}
```

`Legacy` contains the complete original report. `Alert` preserves request-model
alerts and T3/T4 hits. Lower tiers without supporting field evidence may move
to `Review`. Keep the review queue when evaluating recall. A new field alert
requires a high score and local risk evidence. Scores rank fields and do not
estimate a site's attack prevalence. For field-only scoring, use
`DissectHTTPParamsInto` and `fields.Predict(&vectors[i])`.

The [field extractor](../cmd/secvec-http-param/main.go) accepts one explicitly
labelled field per JSONL record. The [offline trainer](../cmd/secvec-http-param/train.py)
fits six prefix widths, calibrates each on a separate split and supports
`--drop-groups 120` for retraining with one HTTP feature group removed at a time.

### HTTP region selection

The `minirehs_regions` build tag enables `SelectHTTPRegionsInto` and the
inline HTTP detector. The module pins the compatible scanner. Use the
same build tag when building an application that calls these APIs.

```sh
go test -tags minirehs_regions ./...
```

Use one workspace per worker. Import `github.com/yaklang/minirehs/ragel`
for the two budget types. Here is an example for offline evaluation.

```go
model, err := secvec.DefaultHTTPParamModel()
if err != nil {
    return err
}
var w secvec.HTTPRegionWorkspace
defer w.Close()
cfg := secvec.HTTPRegionConfig{
    Limits: ragel.RegionLimits{MaxRegions: 1024, MaxBytes: 128 << 10},
    Selection: ragel.RegionSelection{MinK: 2, MaxK: 32, ExpandAt: 0.05},
    Model: model,
}
report, err := secvec.SelectHTTPRegionsInto(request, cfg, &w)
if err != nil {
    return err
}
for i := range report.Fields {
    f := &report.Fields[i]
    fmt.Println(f.Index, f.Location, f.Rank, f.Prediction.Score)
}
```

* N bounds the fields and total field bytes accepted across locations.
  An oversized field is skipped whole. A zero limit removes that bound.
  HTTP framing and content decoding have separate limits. Bound request
  size at ingress. Inspect `Stats.Incomplete` and `Stats.OmittedFields`.
* The parser frames values before Ragel processes nontrivial payloads in
  independent lanes. Ordinary cookie keys supply context separately from
  their values. Admitted values contribute to peer features. Same-score
  ties follow field order. The screening path can also collect type-like
  names as `Identifier` regions. They use remaining field and selection
  capacity after values. These supplementary regions are excluded from
  the global value aggregate and the existing value classifiers.
* K controls how many 128-dimensional vectors to finish and optionally
  classify. A nil model returns just vectors and ranks. Set only `MaxK`
  for fixed K, or leave `Selection` empty to return all fields. The
  example keeps the best two when available, then expands to at most 32.
  `ExpandAt` is a rank threshold, independent of prediction probabilities.
* The default scans each nontrivial field once. Setting `Refocus` allows
  extra local scans of some long fields, counted in `Refocused`. Long
  or fenced content can differ from the document-oriented legacy path.
* Results borrow the input and workspace until reuse. Dense result buffers
  scale with K and framing metadata scales with N. Treat `SelectionCapped`
  or incomplete scans as requiring separate review. The shortlist alone
  cannot establish that a request is safe.

### Multi-vector HTTP request model

With the same build tag and workspace, `DefaultHTTPMultiModel` makes one
request decision. It leaves `AnalyzeHTTP` and the parameter models unchanged.
Load the model and configuration once, then reuse one workspace per worker.

```go
model, err := secvec.DefaultHTTPMultiModel()
if err != nil {
    return err
}
cfg, err := secvec.DefaultHTTPMultiConfig()
if err != nil {
    return err
}
var w secvec.HTTPRegionWorkspace
defer w.Close()
result, err := model.AnalyzeInto(request, cfg, &w)
if err != nil {
    return err
}
fmt.Println(result.Prediction.IsAttack, result.Prediction.HighConfidence,
    result.Incomplete, len(result.Regions.Fields))
```

* `EmbedHTTPMultiInto` exposes the same representation without classifying.
  `Global()` summarizes all admitted values in 128 dimensions, including
  protocol context, peak and average features, and cross-field evidence.
  A lightweight ranker selects K local 128-dimensional vectors. The default
  policy admits up to 1,024 values and 128 KiB of field data and keeps
  2–32 values when available, expanding at rank 0.05. Changing this policy
  can affect calibration. Rank is a selection priority.
* Ragel tracks a 64-byte punctuation window at 32-byte intervals during
  each payload scan. The request path never asks for a second local scan.
  The classifier reads 248 features, combining the global view with a
  weighted mean of the local views. Each weight is `rank² + 0.0001`.
  Pooling replaces coordinates 48–55 with window statistics and drops the
  final eight key-sketch coordinates. The returned field vectors stay intact.
* Treat `Incomplete` as a coverage warning, including framing or decoding
  gaps, omitted fields and selection saturation. Handle incomplete negatives
  separately. Read field metadata before reusing the workspace or input.
  Only the request receives a verdict.

The [request extractor](../cmd/secvec-http-multi/main.go) reads JSONL with
base64 `request`, `label` (`benign` or `attack`) and `split` (`train`,
`calibration` or `validation`). Keep related sites, routes and campaigns
together when splitting. The [trainer](../cmd/secvec-http-multi/fit.py) can
also fit the ranker from separately labelled field rows. Use the same
ranker for request extraction and inference.

```sh
go run -tags minirehs_regions ./cmd/secvec-http-multi < requests.jsonl > requests.bin
python3 cmd/secvec-http-multi/fit.py request requests.bin output --ablate
```

### Inspecting HTTP context and site anomalies

`model.InspectInto(request, cfg, nil, &w)` adds context checks while each
Ragel lane is live. It preserves the raw model output in `Prediction`.
`Signals` records the additional evidence. Encoded NULs and combinations
of unusual encoding with path syntax can raise `Alert`. A complete proxy
report with no competing field evidence can move to `Review`. This is a
shape check on extracted leaves, with no claim of browser authentication.
Keep a separate queue for `Review`, which also covers incomplete negatives.

For a stable service, build an optional read-only profile offline using
trusted, complete requests from that service. The example allows up to
4,096 routes and 65,536 field definitions in total. It requires 64
observations before judging a field's distribution.

```go
builder, err := secvec.NewHTTPProfileBuilder(4096, 65536, 64)
if err != nil {
    return err
}
for _, raw := range trustedRequests {
    if err := builder.ObserveTrusted(raw, cfg, &w); err != nil {
        return err
    }
}
profile, err := builder.Freeze()
if err != nil {
    return err
}
inspection, err := model.InspectInto(request, cfg, profile, &w)
if err != nil {
    return err
}
fmt.Println(inspection.Alert, inspection.Review, inspection.Signals)
```

The profile covers method and route template, query keys, form fields and
JSON leaves from all admitted fields, including those outside K. Dynamic
REST route segments (integers, UUIDs, ULIDs, hex digests and prefixed
identifier tokens) fold automatically into canonical route templates, and
each observed field tracks a 12-class semantic domain lattice (`IntID`,
`Float`, `UUID`, `HashToken`, `Timestamp`, `Enum`, `Contact`, `URLPath`,
`NaturalText`, `JSONSubdoc`, `RichMarkup`, `CodeQueryDSL`) discoverable via
`profile.FieldDomain(method, path, loc, key)`. Calling
`profile.WithDomainIntelligence()` activates domain-aware screening:
strict scalar domains (`IntID`, `Float`, `UUID`, `Enum`, `Timestamp`,
`HashToken`) raise `HTTPBehaviorDomainViolation` on syntax-breaking
injection probes, whereas mature `RichMarkup` and `CodeQueryDSL` domains
resolve domain-coherent reviews (`HTTPResolvedBusinessDomain`) without
suppressing cross-domain exploit chains. For full request-response
correlation, `HTTPDetector.AnalyzeExchangeInto` pairs request intent with
response status, headers and body signals (`analyzeResponseBody2x`) into an
owned `HTTPExchangeAssessment`. Select profiles by trusted service identity
and refresh them offline when APIs change. Route templates can contain
static path segments. Protect profiles accordingly. The live path never
learns from traffic.

For a read-only data service that intentionally publishes an entire table,
the host can declare that contract after authentication and routing.
`profile.WithPublishedReads(secvec.HTTPPublishedRead{Path: "/reports",
Parameter: "sql", Table: "Books"})` returns a new profile and an error.
A nil profile is valid. Calling the method again replaces the catalog.
Use a separate profile per authorized service. The request's Host header
does not establish service identity.

`ScreenInto` and `DetectInto` can resolve a lexical SQL alert for an exact
`SELECT * FROM Books` on that path in a single GET query parameter.
Use HTTP/1.1 origin form, percent-encoded spaces and literal case-sensitive
path, parameter and table names. Additional parameters, a request body,
other evidence or incomplete coverage prevent this resolution.
`BaseAlert` records the original alert and `HTTPResolvedReportQuery`
identifies the interpretation. The catalog never authorizes execution.
SQL outside the contract still goes through normal detection.

### Tiered HTTP decisions and cookie values

The same `minirehs_regions` build supports an optional verifier. Create the
filter once and give each worker a reusable `HTTPRegionWorkspace`. The
default configuration keeps the same request model, field budgets, ranker
and adaptive K. Existing APIs retain their original decisions.

```go
filter, err := secvec.DefaultHTTPFilter()
if err != nil {
    return err
}
cfg, err := secvec.DefaultHTTPMultiConfig()
if err != nil {
    return err
}
var w secvec.HTTPRegionWorkspace
defer w.Close()
result, err := filter.FilterInto(request, cfg, nil, &w)
if err != nil {
    return err
}
fmt.Println(result.BaseAlert, result.Alert, result.Review, result.Incomplete)
```

* `BaseAlert` preserves the result of `InspectInto` for comparison. A
  previously alerted request lacking corroboration goes to `Review`.
  Handle review separately, including incomplete negatives. Dropping the
  queue loses coverage. An optional trusted profile can replace `nil`.
* The filter uses bounds on remaining leaves to stop once tree decisions
  are fixed. It checks structural evidence within a field and scores only
  selected candidates. `RequestTrees`, `ScoredValues` and `ValueTrees` count
  this work, excluding the field ranker. Inspection never rescans a winner.
* For diagnostics, `model.InspectValuesInto(request, cfg, nil, &w)` returns
  the full request score and `Values[i]` aligned with `Regions.Fields[i]`.
  Both slices expire on workspace reuse. The separate 160-coordinate
  value schema includes 88 payload coordinates, eight carrier indicators,
  32 structure features and 32 differences between the raw and normalized
  scanner tracks. Ordinary cookie names are excluded. `DimValueMixed`
  flags a joint key/value scan. A truncated track supplies no decode deltas.
  Fast scalar paths supply only selected purity indicators.
* To fit a verifier, use the field-labelled JSONL format above. Partition
  sites, routes, decoded values and related examples before extraction.
  Repeated keys require a zero-based `occurrence` in wire order. Use
  `DecodeHTTPValueModel` and `NewHTTPFilter` to load a custom verifier.

```sh
go run -tags minirehs_regions ./cmd/secvec-http-value < fields.jsonl > values.bin
python3 cmd/secvec-http-value/fit.py values.bin output --ablate
```

### Screening HTTP traffic

Use `ScreenInto` to distinguish direct alerts, unresolved requests and
contextual passes. It shares the two forests with `FilterInto`. Existing
callers keep their previous coverage budgets and decisions.

```go
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil {
    return err
}
result, err := filter.ScreenInto(request, cfg, nil, &w)
if err != nil {
    return err
}
switch {
case result.PolicyViolation != 0:
    // Apply the service's schema policy. The request can also have attack evidence.
case result.Alert:
    // Handle an attack alert.
case result.Review:
    // Inspect further, including incomplete negatives.
case result.Resolution != 0:
    // Contextual pass. Count or sample by reason for drift monitoring.
}
```

* Each worker owns one workspace. The preset admits up to 8192 fields and
  128 KiB of payload per request. It retains the same adaptive 2–32 fields.
  The screen handles up to 128 nested JSON containers. Deeper inputs
  report both `HTTPJSONDepthLimit` and `HTTPJSONFraming`. The stack
  grows only for documents exceeding 32 levels.
  The per-field decoder can grow to 128 KiB. Raw protocol framing, decoded
  tracks and bounded token inspection are separate from the single payload
  submission per field. Selected values are never submitted again.
* `cfg.MaxDecodeBytes` bounds each transfer, content, charset and individual
  field decoder in `ScreenInto` and `DetectInto`. The default is 128 KiB.
  Set `cfg.Limits.MaxBytes` independently to bound total admitted field bytes.
  Bound the raw request at the HTTP server as well.
* For a worker handling uploads, one option is to set both limits to
  `512 << 10` and call `w.SetStandardByteLimit(128 << 10)`. This reserves
  space above 128 KiB for a plain unstructured body or multipart upload
  that fits together with the existing fields. It never increases either
  configured limit or the budgets for compressed data, transfer decoding,
  RPC, media, or decoding individual MIME parts. Zero restores uniform
  budgets. Measure tail latency with representative large requests before
  enabling the reserve. The benchmark accepts `-standard-bytes`.
* Supply one complete request. The detector checks chunk endings, trailers,
  gzip members, deflate streams and length conflicts. If a trusted upstream
  has already decoded Content-Encoding, set `cfg.ContentDecoded = true`
  only for those requests. Any Content-Length and transfer framing must
  describe the supplied bytes. Never derive this setting from a client header.
* `result.Regions.CoverageIssues()` returns a bit mask. For example,
  `HTTPBodyDecodeLimit` means a partial body decode and `HTTPSelectionLimit`
  means a qualifying field exceeded the retention limit. Multiple causes
  can occur together. Incomplete requests stay in review unless evidence
  warrants an alert. `FilterInto` retains its legacy decoding behavior.
* `ScreenInto` and `DetectInto` record the first independently confirmed
  behavior in `result.Evidence`. When `Kind` is nonzero, `Location` and
  `Track` identify where the evidence appeared. `Index` is the input field
  number and can be matched against `HTTPRegion.Index`. A field outside
  top-K can still trigger an alert. The record contains no request bytes.
  A zero kind leaves the model and context checks responsible for the decision.
* `HTTPBehaviorPromptDirective` records a scoped instruction in an explicit
  input field or the user's content in a JSON `messages` array. The scanner
  binds the action and its object on one track. The role may follow the
  content on the wire. Separate elements cannot provide a missing role.
  This behavior is observational in shadow mode and cannot authorize
  `WouldBlock`. Other security checks still cover all fields.
* `HTTPBehaviorSystemPath` records a sensitive file reference with paired
  anomalous separators or repeated traversal in one field. The independent
  `HTTPExposureProbe` signal identifies GET or HEAD requests for private
  files, backups or source-control metadata at the end of the request path.
  Account for intentional file hosting when choosing an enforcement policy.
  Neither signal establishes that the server returned the file.
* Screening includes unkeyed Cookie fragments. A request target containing
  unescaped spaces is inspected through the final HTTP version delimiter
  and marked incomplete. Keep the upstream HTTP parser responsible for
  rejecting malformed framing.
* Multipart boundaries keep their original case and must match a line.
  File names, extended file names and part contents are separate inputs.
  Oversized files leave room for following fields and require review
  unless the request already alerts. Recognized PNG, JPEG, GIF and WebP
  envelopes use a dedicated embedded-script scan. It sees every admitted
  media byte and shares a `MaxDecodeBytes` budget across the request.
  `HTTPMediaLimit` indicates partial media inspection. `MediaBytes` is
  included in `ProtocolBytes`. The scan does not decode image pixels,
  unpack archives or certify that a file is safe to store or execute.
* A complete browser proxy report, a metadata link, an inert link, a
  numeric preference array or a page title can explain an unconfirmed
  model signal. Coverage gaps prevent a contextual pass. Weak matches
  across many fields may still require review. Monitor both the alert and
  review queues on local traffic before enforcing any action.
* A browser timing report can copy a cookie into a JSON `cp.RT` value
  with HTML-escaped separators. Screening can return `HTTPResolvedMetadata`
  for the resulting entity count alone. This requires one complete timing
  record, a page domain matching both Origin and Referer, and no competing
  evidence. The headers supply context only. The detector still evaluates
  the original Cookie header and all sibling fields independently.
* The default profile remains advisory. For a single service with a stable,
  exhaustive contract, call `closed, err := profile.ClosedService()` after
  freezing the profile, check the error and pass `closed` in place of
  `nil`. A completed request violating the learned route, field count,
  field name, type, length or punctuation constraints raises a policy
  alert. A policy violation alone does not establish malicious intent.
  Check the profile against separate trusted traffic after every API
  change. Route templates and field summaries cannot express arbitrary
  business rules or authorization decisions.
  Use `profile.AuditClosedService()` for an independent policy signal.
  It returns a copy that records `PolicyViolation` without turning a
  contract violation into an attack alert.

### Resolving HTTP reviews inline

With `minirehs_regions`, initialize the detector and screening configuration
once per service. Call `DetectInto` directly on each complete request. It runs
the screen internally and reuses the retained fields for eligible reviews.
Calling `ScreenInto` first would scan the payload twice.

```go
detector, err := secvec.DefaultHTTPDetector()
if err != nil {
    return err
}
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil {
    return err
}

// Each worker consumes a channel of complete requests and owns its workspace.
var w secvec.HTTPRegionWorkspace
defer w.Close()
for request := range requests {
    result, err := detector.DetectInto(request, cfg, nil, &w)
    if err != nil {
        return err // No valid decision.
    }
    switch {
    case result.Alert:
        // With a closed profile, check PolicyViolation separately.
    case result.Incomplete:
        // Preserve incomplete coverage even when review is also set.
    case result.Review:
        // Route unresolved requests to further inspection.
    default:
        // Pass.
    }
}
```

First-stage alerts and passes are final. Automatic release requires complete
coverage and agreement on every candidate. Promotion requires corroborating
evidence in the same field. Monitor `Outcome` to separate protected requests,
model abstentions, releases and promotions. `ReviewFields` and `ReviewTrees`
measure the extra work. `Regions` borrows the request and worker storage until
reuse or close. Validate both queues on representative traffic before enforcement.

For unresolved requests, `result.ReviewReasons()` returns a bit set.
For example, coverage loss and a budget limit can describe the same
request. Count that request once when estimating operator load. Use
`result.CompleteReview()` to separate full-coverage detector abstentions
from incomplete scans, and `issues.ProtocolOrContainerGap()` versus
`issues.BudgetOrCodingLimit()` to separate framing/coding defects from
configured resource limits or unavailable codecs. Check `Incomplete` on
alerts as well. A missing or unsupported coding is reported separately
from corrupt data in a supported stream.

Call `w.SetContentMode(secvec.ContentCompact)` once per worker to retain
profiles for selected fields. Use `w.RegionContent(i)` with indices from
`result.Regions.Fields` before reusing the worker. The returned profile
contains no input slices. `Scalar` means only a shape was available and
`Mixed` means that a name and value shared a lane. Collecting profiles
disables the User-Agent cache. `ContentOff` releases the profile buffers.

`Attribution` records the source of an alert and the causal field when
available. For offline selection audits, call
`detector.DetectTraceInto(request, cfg, profile, &w, trace)` in place of
`DetectInto`. It returns the decision, an updated slice of `HTTPFieldTrace`
and an error. Each trace entry has an input index, field component,
occurrence and rank. Rank zero means the field was dropped by selection.
`FormPlus` marks an explicit `+` to space conversion in a query or form.
For paths and cookies the raw track retains the literal character.
`InferredPlus` marks cases where the decoded track also considered form
semantics. JSON strings keep literal plus signs even alongside percent
escapes. `NormalizedBytes` reports the length of the decoded track, if any.
Omissions before ranking are counted separately. Pass the entire returned
slice to the next call for reuse. Names can contain sensitive information
and borrow storage until worker reuse or close.

To compare value selection without changing a detector, configure
`w.SetSelectionProbe(&secvec.HTTPSelectionProbe{Selection: cfg.Selection,
Order: secvec.HTTPSelectionWindow, Visit: collect})`. The callback receives
a `secvec.HTTPSelectionSample` with its own pooled vector and value slots
from the same scan. It can use a different bounded K (maximum 256).
Copy any fields needed beyond the callback. Supplemental identifiers
stay outside both value pools. Pass `nil` to disable the probe. Use the
primary result for classification, attribution and coverage.

`w.SetStructureOptions` enables a separate syntax observer. With
`HTTPStructureAll`, set `Track.InnerLanguages` to `ragel.SyntaxAll` and
`Track.XMLAttributes` to true for quoted XML attributes. The observer
uses the declared XML media type. `StructureProjection.LeafBody` and
`Inner.RawXMLAttributes` refer to the raw field. Map a nonempty range
to the supplied request using `HTTPSourceMap.WireRangesInto`. The two
optional 32-coordinate projections `SQLFlow()` and `SQLComparisons()`
describe source relationships and operand pairs independently of the
embedded models. Check syntax limits separately from detector coverage.

Set `Track.HTMLAttributes` to link valued HTML attributes to opening
tags and embedded calls. The equivalent payload option is
`ragel.SyntaxOptions{Languages: ragel.SyntaxAll, HTMLAttributes: true}`.
`StructureProjection.HTMLAttributes` keeps up to two spans on `FieldView()`.
`Omitted` counts committed attributes lost at either retention limit.
`Unfinished` counts values begun in abandoned or unfinished tags.
Check the raw ranges before mapping to the wire. A recovered tag, a
handler name or a child call alone cannot establish execution or intent.
Offline, use `-structure all -html-attributes` in `secvec-replay` or
`-html-attributes` in `secvec-syntax` for the larger per-track sample.

With `Track.Sequence`, `StructureProjection.Sequence` exposes 96 optional
coordinates in `SequenceFeatureNames()` order. The raw and primary blocks
measure token and role distributions, conditional entropy and local
relationships. The last block compares the field and normalization views
to raw. A missing view is marked separately. These features have no effect
on the embedded models. For offline training, `secvec-structure -sequence`
appends the winner and peak vectors for Payload or the first, peak and
rank-weighted local vectors for HTTP. The stream version is `0003` or
`0004` when `-inner-languages` is also enabled. Existing rows remain the
prefix of each extended row.

Keep `HTTPFramingOptions` at zero unless the upstream representation
is known. `WireMessage` requests a single length-framed HTTP/1 message.
`UnfoldHeaders` permits restricted folding of ordinary headers.
`JSONContainers`, `Base64JSON`, `JSONSingleQuotes` and `JSONBareKeys`
describe distinct endpoint contracts for JSON media types. Each extension
remains observable as a protocol anomaly. None authorizes trusting an
upstream content decoder.

The screen separates an exact `select` query or form key from a nonempty
projection value. Both are inspected. Compound and escaped keys keep
their joint view. `HTTPReportedResource` marks a narrowly framed browser
report with an independently accounted-for blocked destination. All
reported values are untrusted, even if the engine resolved the review.

To train a custom detector, partition related requests upstream. Each JSONL
object carries a base64 `request`, a `label` (`benign` or `attack`) and a
`split` (`train`, `calibration` or `validation`). The trainer groups candidates
by request and excludes ambiguous multi-field positives from fitting. Load
`output/review.svhf` with `NewHTTPDetector` and the matching first-stage filter.

```sh
go run -tags minirehs_regions ./cmd/secvec-http-review < labelled.jsonl > review.bin
python3 cmd/secvec-http-review/fit.py review.bin output --ablate
```

## Shadow integration

### Evaluating a shadow policy

The experimental `ShadowInto` API requires `minirehs_regions`. Call it once
per request using the same detector, config and per-worker workspace as
`DetectInto`. The first return value keeps the detector's original decision
and borrowed lifetime. The second is a copy without field names or values.
The library never enforces an action or returns `BLOCK`.

```go
opts := secvec.HTTPShadowOptions{} // unknown capture quality
if completeMessage { // established by the adapter
    opts.Input = secvec.HTTPInputComplete
} else if knownTruncated {
    opts.Input = secvec.HTTPInputPartial
}
detected, advice, err := detector.ShadowInto(request, cfg, nil, &w, opts)
if err != nil {
    recordFailure(advice.Status)
    return err
}
recordOutcome(detected.Alert, detected.Review, advice.Action, advice.Status, advice.Reasons)
```

`ALLOW` means a complete detector pass within the declared contract.
`OBSERVE` keeps alerts lacking corroboration and context uncertainty visible.
`REVIEW` includes unresolved reviews and incomplete inspections, even when
`Alert` is also true. `WOULD_BLOCK` requires an alert, both high forest
decisions, a supported relation on the attributed field and a retained,
complete, unambiguous scalar. The forests share features. Agreement does
not establish statistical independence. Inspect `Issues`, `Status` and
`Reasons` separately. A missing reason can mean a check was never reached.
Use `Scores: true` for offline audits of the request forest and eligible
attributed values. Check `Scored` and `ValueTested` before using the scores.
These estimates require calibration on the intended population.

| Adapter supplies | Inspection contract |
| --- | --- |
| Independently delimited record | One HTTP/1.0 or 1.1 envelope. The default accepts a separately delimited body. A declaration of complete capture comes from the trusted adapter. |
| HTTP/1 wire message | Set `WireMessage`. Delimit one message upstream and preserve ordered duplicate headers. Provide the complete transfer framing, including chunks when present. Connection parsing and request routing belong to the adapter. |
| HTTP/2 or HTTP/3 | Decode frames and header compression upstream. Convert each stream to one unambiguous HTTP/1.x envelope with consistent authority, target, lengths and duplicate field semantics. Mark any lossy or uncertain conversion as partial or unknown. |
| Already inflated content | Set `ContentDecoded` only when the trusted upstream removed the content coding. Lengths and transfer framing still describe the bytes supplied. Unsupported encodings and exhausted budgets remain observable gaps. |
| Partial capture or missing bytes | Supply `HTTPInputPartial` when known. Leave the input state unknown otherwise. An empty record is an error. Neither state qualifies for automatic disposition. |

Bound wire bytes and queue time upstream. The synchronous call has no
mid-request cancellation. Keep the input and worker exclusively owned until
it returns, even when a caller times out. Account separately for timeouts,
queue drops, configuration failures and consumed budgets. Never turn those
observations into detector passes. `Close` the workspace at worker shutdown.

### Bounded shadow workers

With `-tags minirehs_regions`, use one `HTTPWorker` per lane and trust domain
when the adapter needs admission control, version changes or results that
outlive scratch reuse. The zero worker is ready. Build a plan once from a
verified deployment manifest.

```go
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil { return err }
detector, err := secvec.DefaultHTTPDetector()
if err != nil { return err }
plan, err := secvec.NewHTTPPlan(secvec.HTTPWorkerConfig{
    Version: 1, Detector: detector, Multi: cfg,
    Representation: secvec.HTTPWire1,
    MaxRequestBytes: 4 << 20, RecycleBytes: 512 << 10,
})
if err != nil { return err }
var worker secvec.HTTPWorker
defer worker.Close()
// Repeat inside the lane. Input state comes from the trusted adapter.
obs, err := worker.Inspect(ctx, plan, request, secvec.HTTPShadowOptions{Input: captureState})
recordObservation(obs, err)
if err != nil { return err }
```

The example limits admission to 4 MiB and drops scratch after a request or
decoded total above 512 KiB. These are independent of the default 128 KiB
payload and per-stage decode limits. `RecycleFields` adds a field-count
high-water mark. Wire mode forces wire checks. Use `HTTPRecord1`,
`HTTPConverted2` or `HTTPConverted3` only for trusted records as described
above. The plan does no conversion. Keep its detector, profile and ranker
immutable. Publish a replacement with `atomic.Pointer[secvec.HTTPPlan]`,
load once per request and keep the previous pointer for rollback. Switching
plans clears that lane's scratch and optional header cache before reuse.

The worker refuses concurrent use immediately. Busy, closed, oversize and
pre-canceled calls have `Ran == false`. Expiration detected after a scan
preserves findings and returns an error with incomplete `REVIEW` advice.
`Advice.Status` includes capture and selection gaps beyond `Stats`. Bound
queues upstream. Drain active calls before closing a worker.

For independently delimited exports, `ReconstructedHTTPConfig` builds an
opt-in `HTTPRecord1` configuration. Use it only when the trusted exporter
documents the transformations. Disable every unsupported option in
`cfg.Framing` before creating the plan. Keep the standard `HTTPWire1`
plan for direct traffic.

```go
cfg, err := secvec.ReconstructedHTTPConfig(3, 4<<20)
if err != nil { return err }
plan, err := secvec.NewHTTPPlanWithBulkLimit(cfg, 1)
if err != nil { return err }
```

This preset permits extended JSON, plaintext behind stale content coding,
and a complete protobuf part exported with only the bare multipart media
type. A declared MIME boundary still requires multipart framing. The
binary option reverses a byte-to-Unicode mapping only for a structurally
valid protobuf message or a verified gzip stream. `RestoredBinaryBytes`
counts input bytes. Use decoded entity offsets after restoration.
`ProtobufPart` and binary restoration remain visible as protocol anomalies.
Supply capture completeness separately on each call.

The preset admits up to 16,384 regions with dynamic selection capped at
256. The aggregate reserve is 2 MiB. Scalar and transport decoding keep
the 128 KiB standard budget. Reserve contention, invalid records and
truncation still require checking the returned coverage and advice.

For mixed traffic, share one plan across the workers in a trust domain.
The following example permits two concurrent payload scans to borrow space
above 128 KiB. Keep the number of slots below the number of workers.

```go
cfg.Limits.MaxBytes, cfg.MaxDecodeBytes = 512 << 10, 512 << 10
plan, err := secvec.NewHTTPPlanWithBulkLimit(secvec.HTTPWorkerConfig{
    Version: 2, Detector: detector, Multi: cfg,
    Representation: secvec.HTTPWire1,
    MaxRequestBytes: 4 << 20, RecycleBytes: 512 << 10,
    Budget: secvec.HTTPByteBudget{StandardBytes: 128 << 10, RecordReserve: true},
}, 2)
if err != nil { return err }
```

The body and previously admitted fields must fit together. Plain bodies
and multipart uploads can borrow the reserve. `RecordReserve` also lets
untransformed JSON and form fields share it, with each scalar still capped
at 128 KiB. Transfer, content, charset and MIME decoding retain the smaller
limit. The worker tries to acquire a slot during parsing. If none is
available it continues with the standard budget in the same scan. Check
`obs.Advice.Issues & secvec.HTTPBulkBusy` for contention accompanied by a
payload gap. The worker ran and its advice is `REVIEW`. An ordinary scan
that covered every field incurs no gap from contention alone.

Plan rotation gives the new plan its own slots. Account for overlap during
draining. This limit controls concurrent reserve use. Size worker memory,
request admission and deadlines separately, and measure large-body latency
on the target service before enabling the reserve.

### Classifying business types

The [business example](../examples/12_business/main.go) requires a build
with `minirehs_regions` and the optional business APIs included in v0.3.5.
Use it to break down false positives, coverage gaps and review rates by
workload. Keep unknown requests in the denominator. Labels have no effect
on security decisions, admission, ranking or enforcement.

`HTTPWorker.InspectBusiness` returns the usual observation and a separate
copyable summary. `ShadowBusinessInto` accepts the same capture options as
`ShadowInto`. Reserve `DetectBusinessInto` for a complete input. Classification
uses scalar and scanned fields before Top-K selection. A field in a separate
object, array item, RPC frame or embedded multipart JSON document cannot
supply a missing partner. Cookie and query roles also stay separate. A named
GraphQL selection can bind to the exact `operationName` in that object.
For JSON requests, the observer also links up to three declared variables,
eight uses and the corresponding scalar members of `variables`. It checks
the shapes of `ID`, `String`, `Boolean`, `Int` and `Float`. This covers
a subset of GraphQL. It does not validate the schema. The presence of
both keys alone is a weaker signal.

1. Assign approved labels and independent source or template groups offline.
   Put each original and its derivatives in the same data split and group.
   Fit only complete records. Use a separate calibration split and measure
   transfer on unseen applications. Never learn from unauthenticated traffic
   or use the classifier's output as a security label.
2. Use `HTTPProfile.WithBusinessAliases` for trusted service-specific key
   names. For example, map `copies` to `quantity` at `LocBody`. Names and
   locations match exactly. Built-in roles include `sku` and `quantity`,
   `q` and `page`, `role` and `content`, and `metric` and `value`. The
   immutable vocabulary belongs to the service profile. Select it from
   trusted service configuration. An identical request can have different
   meanings in different applications.
3. `FitHTTPBusiness` deduplicates identical vectors within each group, gives
   each group one vote, and fits up to three spherical centers per label
   by default. A center learns value kinds for paired roles. For example,
   a numeric reading and a JSON boolean reading can both be valid when
   each occurs in enough independent groups. An unrelated `value` in
   another object contributes no support. The 134-dimensional projection
   distinguishes time, reading and quantity roles, including text, numbers
   and JSON booleans. The shape of a document has a separate weight from
   the bound roles. For example, attaching a structured preferences field
   to a metric leaves the metric and reading relationship intact. A lone
   document does not supply a missing value or link different objects.
   `MarshalBinary` exports the centers, labels, aggregate support and
   options. Verify the source of the artifact before calling
   `ParseHTTPBusinessModel`. The embedded SHA-256 checks for corruption.
   A frozen model can be shared by concurrent workers.
4. Use `model.Classify(&summary)`. A match requires sufficient group support,
   cohesion, similarity and margin over other labels. The scores are
   cosines. `Center` indexes the frozen artifact only.
   Every abstention has an empty label. Inspect `Status` to distinguish
   unknown input, incomplete capture, sparse support, distance and ambiguity.
   `Mismatch` identifies paired roles whose observed value kind lacks
   support in the nearest center. A center may have many groups with no
   single value kind supported by enough of them. In that case the model
   withholds the label. The result contains no raw values.
   Only 32 distinct objects containing recognized keys are tracked. Overflow
   prevents classification without shortening the security scan. A request
   with just a path and headers provides insufficient business data.

If an operation moves between query, form and JSON, try
`FitHTTPBusinessContent(examples, options)` with the same observations.
This alternative groups requests by roles, value shapes and ordered pairs
within the same object. A change of carrier alone contributes no weight.
For example, a metric name accompanied by a sentence differs from a
sentence accompanied by a short reading. Each observed combination needs
support from `MinGroups` independent groups in the nearest center.

For a JSON `messages` array the content model also recognizes text parts
inside their owning message. It binds user and assistant text separately.
A message containing exactly `role` and `content` can carry a string or a
list of parts. A supported part contains `type` and `text`. The types
`input_text` and `output_text` must agree with the speaker, while `text`
works for either. The model learns which speakers occur together and
whether unmatched keys are present. Missing support can set
`Mismatch & HTTPBusinessMessage` and withhold the label. The transport
projection and `summary.Signals()` retain the original object boundaries.
Run `go run -tags minirehs_regions ./examples/12_business -content` to
compare identical content assigned to different speakers.

Choose the fitting mode offline. The serialized model records its
projection, so the application uses `Classify` in both cases. Existing
business artifacts keep their previous behavior. Deploy the reader with
content support before sending a new artifact to a worker.

For deployment, `bound, err := model.BindVocabulary(profile)` pins a copy
to a specific alias mapping. Nil pins the built-in vocabulary. The original
model stays portable. Marshal the bound copy to persist the fingerprint.
It includes the locations, names and targets, independent of entry order.
The model does not store the alias strings. At startup check
`bound.AcceptsVocabulary(profile)`. A complete observation made under a
different vocabulary yields `HTTPBusinessVocabularyMismatch` and no label.
This check cannot detect a wrong service choice if both the model and
vocabulary belong to that other service. Authenticate both artifacts.

The first preview stored document shape and bound roles in one block.
Loading or re-encoding those business models preserves their original
weighting. To adopt separate weights, refit the centers using approved
examples and validate the new artifact before switching traffic.

Check `summary.Gaps()` when `summary.Complete()` is false. Both direct and
shadow detection with a confirmed complete capture reject unreliable
observations, including repeated invalid encodings. A security alert may
still have complete coverage. Keep the security result and exclude the
observation from fitting. The scope and variable limits apply only to
this classifier. An unverified or missing capture cannot yield a label.

To measure relation coverage before fitting a model, use
`secvec-scale-bench -mode shadow -business-observe` on complete frames.
`business_relations` gives record, alert, review and matched counts.
Each complete observation contributes to one of `any`, `none` or `conflict`.
The individual relations within `any` can overlap. An event and a metric
can both be present in one request. These counts measure field relationships.
Verifying the business categories requires labels. `business_relation_sha256` covers the
ordered signal masks, gaps and conflicts, independently of the model.

For a paired offline load test, use `-business-model path/to/model`
with identical frames, worker count and capture options.
Both modes accept `-business-aliases path/to/aliases.json` with an array
of `HTTPBusinessAlias` objects, for example
`[{"location":"body","name":"copies","as":"quantity"}]`. Supply each
key once in lowercase or with its initial capitalized. Files must be
UTF-8 without replacement characters. The benchmark checks bound
vocabularies before replay. It records the alias file hash
alongside the model hashes. File hashes include formatting. The report keeps
`business_statuses` and `business_reference_sha256` separately from the
security `reference_sha256`. Compare the latter with a run that omits
the business model. The serial reference and each worker must agree on
every status, matched center and gap mask. The `business_gaps` counters
count each cause once per request. Multiple causes can overlap, so use
`business_statuses.incomplete` to count distinct incomplete observations.
No class names are written to the report.
Each frame contributes to one `business/` group. Matched requests use
`business/center/<index>`. Look up `model.Center(index)` with the model
identified by the report's hash. Other groups use the abstention status.
The groups include timings, alerts, reviews and complete detection counts.
An alert count alone cannot measure the false positive rate. Compare
against independently reviewed labels for the same population.

### Private aggregate telemetry and offline load tests

`github.com/yaklang/secvec/telemetry` records counters only. Use `NewScope`
with a secret random 32-byte key and configured service and route group
names. Never derive those names from request data. `New` takes SHA-256
digests for the engine, model bundle and effective settings plus the scope,
worker ID and a nonzero interval shared by workers. `EmbeddedHTTPModelHashes`
returns the four individual default asset digests in bundle order. The
load tool hashes their concatenated binary digests. Authenticate model
files separately and use a distinct manifest for external assets.

Use a separate `*telemetry.Window` per lane, scope, version and interval.
Call `RecordObservation` with input length, coarse media enum, elapsed
time, observation and error, including rejected calls. `Record` accepts
the borrowed `ShadowInto` result and a pointer to its advice. Pass nil for
missing advice. A false return counts an instrumentation error once.
Rotate at a request boundary and encode the finished pointer with
`json.Encoder` to a private file. The collector retains at most 128
intervention groups. Groups under five observations and overflow have
separate totals. This suppression offers no formal privacy guarantee.
Protect the reports and keep keys separate.

```sh
go build -tags minirehs_regions -o "$private/soak" ./cmd/secvec-http-soak
"$private/soak" -workers 4 -passes 12 -gc-every 4 \
  -reload-every 4 -review assets/http_review.svhf -windows "$private/windows.jsonl" \
  < "$private/requests.bin" > "$private/passes.jsonl"
python3 tools/secvec-bench/telemetry.py "$private/windows.jsonl" --out "$private/summary.json"
```

Use a private directory and the framed benchmark format. The tool reads
stdin without opening sockets. Capture defaults to unknown, so certified
throughput is zero unless the input contract justifies `-capture complete`.
The default requires wire framing. `-wire=false` selects delimited records.
Every admitted result is checked against an uncached serial shadow scan.
Both paths use the same byte budget across reloads. For example,
`-stage-bytes 524288 -standard-bytes 131072 -record-reserve` reserves
space for larger plain bodies, multipart uploads and untransformed JSON
or form records. Each structured field and each transport, content, charset
or MIME decoder keeps the 128 KiB limit. The request admission cap is
independent. Omitting both reserve flags keeps uniform stage limits.

Reload verifies the exact embedded review asset, then alternates equivalent
plans. The input digest includes framing and labels. Wall throughput includes
work distribution, optional counters and comparison. Latency measures
`Inspect` alone. Input loading, serial checks during setup, sorting, export
and explicit collections are outside timed passes. RSS is a process high
water mark including the resident dataset and oracle. Compare
`post_gc_heap_bytes` across collections to study retention.

Use `--previous` with a separate earlier window file to measure changes
in rates and histogram distributions. Each file covers one scope and
version with unique worker/interval pairs. Keep worker and interval
coverage consistent across collections. The reports contain no labels or
request identities. Rate changes alone cannot establish false positives,
per-request regressions or a causal model effect. Use authorized reviewed
cases for those comparisons. There is no automatic update or enforcement.

### Learning from private HTTP feedback

With `-tags minirehs_regions`, create one `HTTPEdge` per trusted virtual
service. Supply the service ID from the host configuration and a random,
persistent 32-byte key from local secret storage. Keep a separate
`HTTPRegionWorkspace` per worker. Use `DefaultHTTPScreenConfig` and the
same byte budgets for training and serving.

```go
cfg, err := secvec.DefaultHTTPScreenConfig()
if err != nil { return err }
edge, err := secvec.NewHTTPEdge(serviceID, key, cfg)
if err != nil { return err }
learner, err := edge.NewLearner(secvec.EdgeLimits{})
if err != nil { return err }

var w secvec.HTTPRegionWorkspace
defer w.Close()
if err := w.SetEdgeSampleLimit(4); err != nil { return err }

// On a sampled request, call CaptureInto in place of DetectInto.
result, sample, err := edge.CaptureInto(request, nil, &w)
if err != nil { return err }
handle(result.Base.Alert, result.Review(), result.Base.Incomplete)
if !sample.Incomplete() && sample.Fields() > 0 {
    _, err = learner.Observe(sample)
    if err != nil { return err }
}
```

`edge.DetectInto(request, profile, &w)` performs ordinary serving. Check
errors, alerts, coverage and review independently. `Base` always exposes
the detector's original decision. Only a complete, single-cue pending
review with independent permission to pass can be resolved. Alerts,
credentials, navigation and protected or missing evidence retain their
original treatment. `ShadowResolved` never affects serving.

The sampled path adds content measurements while a field's scanner is
live. The optional sample limit covers up to 256 early field ordinals
without changing ranking, K or prediction. `sample.Position(i)` indexes
`Base.Regions.Fields` followed by `Sampled`. Both lists borrow input.
Only the detached `sample` may outlive worker reuse. Its measurements
and keyed identifiers are still private. For asynchronous collection,
use a bounded queue and count dropped observations separately.

Use a single owner for each learner. `Observe` and `Distribution` track
field statistics, drift, new encoding patterns and peer locations.
They never authorize decisions. `Feedback(sample, EdgeFeedback{...})`
accepts a verified `EdgeBenign` or `EdgeAttack` verdict, a producer
`Source` and a `Group` shared by every derivative of an original record.
Assign both IDs out of band. Never use incoming traffic to assert trust.
Defaults allow 2,048 entries per field table, 65,536 feedback records
and 32,768 per source. Start a new window before reaching capacity.

Train in the background with `learner.Train(secvec.EdgeIncremental,
version, expires)`. `EdgeProfile` provides a range-based comparison.
Each rule needs at least three distinct measurements from each of two
independent producers. Their contributions are balanced. An empty
candidate is a valid cold start. A verified attack on a candidate field
revokes in-memory releases from that learner even on duplicate feedback.

1. Feed an independently held-out, representative stream to
   `candidate.NewValidation()` using `Validate(sample, feedback)`.
   Include attack controls. Overlap, malformed inputs or a new miss
   invalidate the run. `Approve()` requires a measured reduction for
   every rule. These minimum checks cannot establish representativeness.
2. Call `edge.Stage(approval)`, compare shadow and original results,
   then explicitly call `edge.Promote(version)`. `Status()` exposes
   active and shadow versions and counters. `Rollback(version)` cancels
   a shadow or reverts one serving release. Expiry restores base decisions.
3. Serialize operator changes. `Save(path)` writes an authenticated,
   encrypted checkpoint with private permissions. Keep its returned
   high-water mark in independent, trusted monotone storage. Rollback
   also consumes a version. Persist it before a restart. Use
   `Load(path, minimum)` on a fresh edge with the same configuration
   and secret. A restored image has no connection to earlier learners.
   It contains only serving rules, one predecessor and version metadata.
   An old file alone cannot prove freshness. Rotate keys before 2³² seals.

Checkpoints are bound to the exact content weights. To keep serving a
checkpoint from the first classifier, construct the edge with
`NewHTTPEdgeWithContent(serviceID, key, cfg, secvec.ContentV1)`.
Moving to `ContentV2` requires new observations, validation and shadow
deployment. A failed restore never enables an older model automatically.

`cmd/secvec-edge-bench` measures learning prefixes with framed inputs and
digest-checked sidecars. `-train` selects the control window with a
feedback sidecar. For repeated names, `-occurrences` joins aliases by
route, value role, container, name and zero-based occurrence using
`edge.CaptureTraceInto`. Whole documents are counted separately as
`Entities`. Only `Annotated` scalar targets contribute to `Retained`.
`FocusUsable` includes an auxiliary sample when enabled.

Its `-timing` mode rotates cases on the same
offline requests. The synthetic lifecycle fixture is independent of the
timed traffic. `sampled` sends about 1% to a bounded observation queue,
`sample` captures every request, and `shared` and `dedicated` continuously
train on detached controls with zero or one extra Go execution slot.
CPU and allocation figures include background work.

## Performance and evaluation

### Measuring single-worker HTTP throughput

```sh
go test -tags minirehs_regions -run '^$' -bench '^BenchmarkHTTPInline$' -cpu 1 -benchmem ./secvec_tests
go run -tags minirehs_regions ./cmd/secvec-http-bench -runs 3 < labelled.jsonl
```

The offline benchmark accepts one base64 `request` per JSON object, with
an optional `label` of `benign` or `attack`. For large local replays,
`-format framed` reads a big-endian uint32 record ID, one label byte
(0 benign, 1 attack), a big-endian uint32 request size and the raw HTTP
bytes. The default `-max-request-bytes` is 16 MiB and `-max-bytes`
allows 256 MiB of requests per dataset. It never sends requests.

Each output line measures one in-memory pass through a warmed detector
with one worker and `GOMAXPROCS=1`. The elapsed time excludes loading,
warmup and sorting. Input MB/s and Mbit/s count raw HTTP bytes including
headers. Complete-input Mbit/s counts only requests without an
`Incomplete` flag over the same elapsed time. Protocol and field byte
counts can overlap. Do not sum them. Compare like-for-like traffic and
check omitted fields, verdicts per label, Go heap allocations and the
P50 to P99.9 call latencies in nanoseconds. These rates exclude network
and TLS work.

Compare coverage and cost by setting `-max-fields`, `-max-payload-bytes`,
`-max-decode-bytes`, `-min-k` and `-max-k`. Only use `-content-decoded` for
trusted, already decoded captures. Each line includes the settings and
counts requests by `incomplete_reasons`. Those counts can overlap.
`review_reasons` follows the same rule for final reviews. Measure
projection cost with `-content-mode compact` or `-content-mode detailed`.
Add `-content-scores` to classify every retained non-scalar region during
the timed call. `scored_profiles` counts those evaluations.
`payload_Mbit_per_second` measures the admitted field bytes and
`complete_requests_per_second` excludes incomplete requests from the
count while retaining their processing time.
`complete_payload_Mbit_per_second` excludes payloads from incomplete
requests. The tool also groups latency by size, field count and K.
Process CPU time and peak RSS are reported on Linux and macOS. The
worker estimate measures retained Go heap after collection and excludes
native allocations. Use `-rows NEW_FILE` for private per-input timings.

Services with recurring browser traffic can opt into one of two
worker-local caches. `w.SetUserAgentCache(256)` considers the first
eligible User-Agent value of 24–512 bytes. `w.SetHeaderCache(256)`
considers User-Agent, selected negotiation, caching, client hint and
fetch metadata values of 8–512 bytes. Both modes skip credentials,
cookies, referrers and custom headers. Each call replaces the previous
cache. Zero entries clears it (the default), and the limit is 4096.

Keep each worker within a single trust domain. It retains salted SHA-256
digests and feature projections of neutral values without header text.
Treat both as sensitive. Reuse may be observable through timing.
Leave it off where those trade-offs are unacceptable.

Every header goes through HTTP parsing and consumes its usual field
and byte budgets. A hit reuses only the payload prefix and syntax
window at the original batch position. Ranking, peer features and the
decision are recomputed. Misses pay for a digest and a normal scan.
Content observations and refocusing disable reuse.

Compare the default with `-user-agent-cache 256` and `-header-cache 256`
in separate runs. `header_cache_lookups`, `header_cache_hits` and
`header_reused_bytes` include the User-Agent subset reported separately
under `user_agent_*`. Each timed pass starts with an empty cache.

### Public timing workloads

These commands reproduce the v0.3.5 public workload on a checkout of the release. They use Go 1.22.12, Python 3.11+ and a local scratch directory. For Pure Go, change the build environment to `CGO_ENABLED=0`. All inputs are in memory before timing. The serial reference checks each observation. The worker count also sets `GOMAXPROCS`. The CLI uses batch size 16 and a warm-up of 512 inputs per worker by default.

```sh
umask 077
work=$(mktemp -d)
python3 tools/secvec-bench/sample_http.py "$work/http.bin"
python3 tools/secvec-bench/wild.py examples/datasets/wild_github_benchmark.jsonl "$work/wild"
CGO_ENABLED=1 go build -mod=readonly -buildvcs=false -tags minirehs_regions -o "$work/scale" ./cmd/secvec-scale-bench
for workers in 1 2 4 8 12 16 20; do
  "$work/scale" -mode payload -workers "$workers" -runs 5 < "$work/wild/requests.bin"
  for mode in http shadow; do
    "$work/scale" -mode "$mode" -wire -capture-complete -workers "$workers" -runs 5 < "$work/http.bin"
  done
done
```

| Frame file | Records | Input bytes | SHA-256 including frame headers |
| --- | ---: | ---: | --- |
| Wild documents | 3,554 | 12,884,956 | `f19fc75355a462b8d2aca8f1ff8bef3cde759a2ff04b78baa667ada131bc9a93` |
| Generated wire requests | 65,536 | 44,206,124 | `83268060e18f60bb67a9f74246d6c0fa6e3508b5ab53bba23b14f5b9a600693e` |

Each 32-request cycle contains eight short GETs, ten searches, six form submissions, seven JSON messages and one multipart upload. The generator varies identifiers and content lengths. The frames carry no security labels. Do not use this synthetic workload to estimate false positives. The wire set has 35,983,404 effective payload bytes. The command asserts capture completeness because the generator provides one whole request per frame.

The [release data](../site/assets/data/benchmarks.json) includes complete input and payload rates, per-pass throughput, total process CPU time, service latency, Go allocations and request-size buckets. `complete_qps` uses all inspected records except incomplete ones. `complete_passes` counts complete non-alerts that did not require review. Median latency statistics summarize per-pass percentiles. Size buckets describe individual service times and make no assumption about time spent on neighboring requests.

| Input size | Documents | Payload mean / P99 µs | HTTP requests | HTTP mean / P99 µs | Shadow mean / P99 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1-128 B | 1,483 | 15.3 / 36.6 | 16,384 | 2.0 / 3.5 | 1.9 / 3.7 |
| 129-512 B | 537 | 23.0 / 59.4 | 32,768 | 7.8 / 12.3 | 7.6 / 12.2 |
| 513-2048 B | 478 | 46.8 / 149.0 | 10,240 | 16.3 / 27.1 | 16.0 / 26.9 |
| 2049-8192 B | 607 | 174.9 / 518.1 | 4,096 | 44.8 / 63.7 | 44.6 / 65.2 |
| 8193+ B | 449 | 730.2 / 2221.1 | 2,048 | 223.7 / 284.4 | 223.7 / 287.5 |

The table uses one CGO worker on a shared M1 Ultra. Measure your own distribution before sizing a service. The benchmark also supports fixed arrival rates with `-rate`. Queue time is measured from scheduled arrival to service start. A busy machine can change both the service distribution and the sustained arrival rate.

### Worker scaling and fixed arrivals

Build `cmd/secvec-scale-bench` for a separate multi-worker replay. It reads
the same private binary frames as `secvec-replay`. Each worker owns its
scratch and shares the read-only models. The command sets `GOMAXPROCS` to
the worker count. An ordered serial pass computes the reference digest.
Warm-up and timed passes check each observation against its own reference.
Input limits reject an oversized corpus as a whole.

| Mode | Path | Additional inputs |
| --- | --- | --- |
| `payload` | Reusable `PayloadWorker` | |
| `payload-pooled` | Default `DetectPayload` | |
| `semantic` | Payload with experimental ranking | `-semantic-model` |
| `http` | `DetectResultInto` | |
| `shadow` | `HTTPWorker.Inspect` | |
| `http-semantic` | HTTP with experimental ranking | `-semantic-model` and its matching `-joint-model` |

Use a fresh private output directory for each configuration. This example
uses complete HTTP records. Only set `-capture-complete` when the capture
guarantees it. Use `-wire` for framed HTTP/1 wire messages. HTTP modes
require the `minirehs_regions` build tag.

```sh
go build -tags minirehs_regions -o "$work/scale" ./cmd/secvec-scale-bench
series=$(mktemp -d "$work/http.XXXXXXXX")
for workers in 1 2 4 8 12 16 20; do
    for rate in 0 20000; do
        "$work/scale" -mode http -capture-complete -workers "$workers" \
            -runs 3 -shuffle 2601 -batch 1 -rate "$rate" \
            < "$frames" > "$series/$workers-$rate.jsonl" || exit 1
    done
done
python3 tools/secvec-bench/scale.py --out "$series/summary.json" "$series"/*.jsonl
```

With `-rate 0` workers run at saturation. A positive rate schedules a
fixed number of arrivals per second across all workers. Each arrival is
timed from its intended start, including scheduler delay and any backlog.
The benchmark drains the entire queue. `service` covers detector time,
`queue` covers time to first execution and `end_to_end` includes both.
The peak counts arrivals still waiting to start. Compare first and last
quarter delays and the drain time to identify persistent overload. Sweep
rates around each measured capacity. Keep `-batch 1` for comparable
saturation and scheduled measurements.

The summary checks input, build, model and serial result digests and
compares only matching settings. It reports medians and ranges across
passes, including each pass's latency percentiles. Parallel efficiency
uses complete input throughput relative to one worker at saturation.
Complete byte rates count only fully covered records and charge the
entire elapsed time. Payload bytes count work on payloads inside those
records. Incomplete results can also have alerts or reviews. Check
`incomplete_only` for the remainder. Group timing by byte size, field
count, media type or semantic reading to distinguish workload changes.
Go allocation rate and estimated retained heap per worker exclude C
allocations. Process peak RSS includes setup and the reference pass.

To evaluate more capacity for plain bodies and uploads, set a higher
`-stage-bytes` and retain a lower `-standard-bytes`. Adding
`-record-reserve` lets eligible JSON and form values share the reserve
while preserving the per-field limit. Compare coverage and decisions on
the same input before adopting a different budget.

For HTTP workloads, `-wire` and `-wire-framing` both require HTTP/1 wire
framing. Use `-unfold-headers`, `-json-containers`, `-base64-json`,
`-json-single-quotes` or `-json-bare-keys` only for workloads with the
corresponding upstream contract. These options apply to the detector,
the shadow worker and the joint ranker. The report records the contract
in `settings.framing` when any extension is active. A fully scanned
request can still have a protocol anomaly. `-capture-complete` describes
the input capture independently of these parser settings.

### Replaying the offline benchmarks

The [benchmark catalog](../tools/secvec-bench/benchmarks.json) maps B01–B12
to inputs, metrics and command options. Python 3.11+ runs the core tools.
The optional Coraza reference has a separate Go module. Keep datasets,
profiles, output rows and diffs in a private directory outside the checkout.
The example below runs the shipped development payload split. The original
split name is retained for traceability.

```sh
umask 077
work=$(mktemp -d)
bench=tools/secvec-bench
python3 "$bench/wild.py" examples/datasets/wild_github_benchmark.jsonl "$work/wild"
go build -tags minirehs_regions -o "$work/replay" ./cmd/secvec-replay
"$work/replay" -mode payload -input-sha256 < "$work/wild/requests.bin" > "$work/run.jsonl"
python3 "$bench/score.py" B01 --mode payload --dataset wild-dev \
    --framed "$work/wild/requests.bin" --labels "$work/wild/labels.jsonl" \
    --positive-label attack --rows "$work/run.jsonl" --revision "$(git rev-parse HEAD)" \
    --out "$work/result.json"
```

For HTTP inputs, use `-mode http`. Enable `-field-names -all-fields` only
for authorized selection audits. `-profile FILE -closed` uses the independent
policy signal. Keep mixed anomaly datasets separate from attack labels.
Report reviews, incomplete inspections and policy violations separately.
Pair two revisions with `--previous`, `--previous-revision` and `--diff`
on the same ordered frames. Use `performance.py` for B11. Blind scoring
requires the frozen revision, settings and corpus manifest.

**Checking a WCP archive for binary body changes**

Some B07 development frames were made by re-encoding every JSON `data`
string as UTF-8 and replacing Content-Length. A string representing one
octet per character can then produce a longer, invalid binary message
whose rewritten length still matches. To measure this on a separate
copy, supply the original WCP objects as UTF-8 JSONL, one per line,
preserving header order, original lengths and values. Supply matching
rows from both classes. Keep the source and both frame sets private.

```sh
python3 "$bench/wcp_octets.py" --projection protobuf --framed "$frames" \
    --archive "$work/wcp-archive.jsonl" --out "$work/protobuf-view"
```

Run `--projection gzip` with its own output directory to check compressed
entities separately. The tool requires an exact digest match to the legacy
request, a reversible one-byte mapping and a matching archived length.
Protobuf requires an unencoded `application/x-protobuf` record. Gzip also
requires one complete member with a valid checksum and at most 4 MiB of
output. Ambiguous or unmatched records stay byte-identical. Each copy
retains all frame IDs, labels and order in `requests.bin`. The manifest
records the input and output digests. `changes.jsonl` links each changed
ordinal to its parent. Report each view separately. Keep the original
scores and never infer an upstream decoding contract from this check.

For a paired enforcement audit use two replay executables on identical
ordered frames. Use `-shadow complete` only with a confirmed capture
contract. Use `unknown` or `partial` for the other input states. The
candidate records exact scores in `secvec.shadow.v1`. Keep both configs,
digests and pairs private. The configuration files record the actual
model, flags, limits and input assumptions for the two runs.

```sh
umask 077
"$baseline" -mode http -input-sha256 < "$frames" > "$work/old.jsonl"
"$work/replay" -mode http -input-sha256 -shadow complete < "$frames" > "$work/new.jsonl"
python3 "$bench/enforcement.py" B07 --dataset wcp-dev --framed "$frames" \
    --positive-label attack --previous "$work/old.jsonl" --rows "$work/new.jsonl" \
    --previous-revision "$baseline_sha" --revision "$(git rev-parse HEAD)" \
    --previous-config "$work/old-config.json" --config "$work/new-config.json" \
    --pairs "$work/private-pairs.jsonl" --out "$work/assessment.json"
```

`enforcement.py` checks ordered identities and requires explicit label
semantics. Supply `--labels` to retain independent reviews. A previous
shadow replay also yields action transitions. The report separates
detector alerts, hypothetical blocks, automatic coverage, abstentions,
unscored labels, byte coverage and request-score calibration. One-sided
binomial bounds assume independent trials. Repeated templates, tuning
panels and unreviewed traffic cannot certify a production false-block rate.
Measure the early-exit path with `secvec-http-bench -shadow` on complete
offline frames. It reports action counts alongside detector results.

`score_ranking` in the payload and shadow reports measures the individual
scores on reviewed binary labels. It groups tied scores, reports missing
values separately and retains available scores on incomplete or reviewed
inputs. The HTTP request forest precedes field confirmation and final
decisions. The sweep measures discrimination on that panel. Fit thresholds
separately before testing a fixed operating point. The empirical false
positive resolution and the one-sided zero-event bound help assess sample
size. Score values alone carry no guarantee of probability calibration.

For HTTP replay, `-selection-probe wire` mirrors the value selector.
`length` and `window` change only which tied candidates enter this second
pool. `-probe-k 4` gives it a fixed cap. The optional `selection_probe`
object reports field indices and the request forest result before any
confirmation or review. Only the main verdict counts toward detection.
Use `-structure all -inner-languages all -structure-evidence -xml-attributes`
to record XML attribute positions. A localized child of a retained
field does not count as an independently selected field.

Use `adjudicate.py sample` for stratified, private review of development
data. Give independent reviewers only the packet. It contains original
bytes in base64, omits predictions and labels, and must stay inside the
authorized environment. `adjudicate.py merge` combines two complete
ballots into a new `--labels` sidecar for `score.py`. Disagreements remain
ambiguous. Preserve the original scores and report the reviewed subset
separately. The command's `--help` describes ballot fields and evidence.

For a shadow deployment, reproduce each symptom with an authorized, scrubbed
or synthetic development fixture. Keep the original label and independent
review separate from the engine's observation. For example, pass
`metadata={"observed": {"decision": "review", "incomplete": True, "issues": 4}}`
to `corpus.Writer.add` when the observed request was sent to review with a
body length mismatch. Use an independent private corpus per input mode and
configuration. Keep credentials, personal data and raw production traffic
out of fixtures. Run only trusted local binaries.

```sh
python3 "$bench/feedback.py" pin --corpus "$work/cases" --baseline "$work/release" \
    --out "$work/lock.json"
python3 "$bench/feedback.py" check --corpus "$work/cases" --baseline "$work/release" \
    --candidate "$work/replay" --lock "$work/lock.json" --out "$work/changes.json"
```

Use `pin --settings FILE` for nondefault limits, for example
`{"dim":64}` for Payload. The pin must reproduce every observation.
Checking replays the release first and verifies the complete trace. Inspect
the private JSON diff even when the exit status is zero. A nonzero status
indicates a failed replay, changed inputs or flagged transitions such as
lost attack alerts, new benign reviews and reduced coverage. Regression
fixtures cannot estimate the frequency of these events in traffic.

## Optional semantic models

`DetectPayloadResult` with zero options and `DetectResultInto` work with the embedded models. To rerank a document, use the loader for the specific optional model format. The document ranker, view ranker and semantic ranker have different inputs. Keep each model digest, version, feature schema and operating thresholds together.

| Use case | Loader and call |
| --- | --- |
| Segment evidence | `DecodePayloadRankModel` with `DetectPayloadWithRank` or `PayloadResultOptions.Ranker` |
| Whole-value readings | `DecodePayloadViewRankModel` with `DetectPayloadViewResult` |
| Payload semantics | `DecodePayloadSemanticRankModel` with `DetectPayloadSemanticResult` |
| Retained HTTP fields | `DecodeHTTPFieldRankModel` and `FieldRankStructure`. Call `RankSelected` after the scan and before workspace reuse. |
| HTTP support from selected peers | `DecodeHTTPJointRankModel`, `JointRankStructure` and `DetectRankedResultInto` |
| HTTP semantics | `DecodeHTTPSemanticRankModel(data, teacher)` with a decoded payload semantic teacher and `DetectSemanticResultInto` |

Install `FieldRankStructure()` or `JointRankStructure()` once with `HTTPRegionWorkspace.SetStructureOptions` and check the returned error. The semantic API uses its own workspace. All three HTTP modes require `minirehs_regions`. The payload interpretation and gram observers (`DetectPayloadWithInterpretations` and `DetectPayloadWithGrams`) are available in the default build without an external ranker. For offline training, `HTTPDetector.ObserveSemanticInto` and `HTTPRegion.TrainingWindow` require both tags.

Payload semantic ranking can be unavailable for multi-segment documents. For HTTP, a complete native scan can still have missing semantic scores. Preserve these distinctions in evaluation. The HTTP semantic method returns an auxiliary ranking without replacing native scores or decisions. Thresholding a ranking can change alert rates. Verify the authenticity of external files before passing them to a decoder.

`HTTPDetector.DetectSemanticResultInto` takes a separate `HTTPSemanticWorkspace` and an initialized `HTTPSemanticRankModel`. Keep the native result and optional ranking separate. Check availability, binding and coverage before comparing scores. A missing or partial reading cannot be treated as evidence for a negative outcome. `SetInterpretationLimits` controls mapping and token budgets. `SetByteBudget` controls the field reservation independently of those limits.

`HTTPSemanticWorkspace.SetValueObserver` is an opt-in diagnostic. A synchronous callback sees borrowed value representations after scoring. `Reserve` can retain additional values outside Top-K. They do not vote. `KeepRawCookies` can retain raw data when an optional decoding hypothesis fails. Check the error coordinate and available source span. The observer enables additional feature work and storage. Pass zero options to disable it. Never retain callback pointers, log sketches as public data or call back into the same workspace. Handle observer errors even when a result was computed.

## Training and evaluation

Independently review labels. Group by source, parent content, template and application before splitting. Hold back new sources for a final evaluation and retire them to development after tuning. Use separate credentials and directories for any private datasets. The following examples expect local input files. Public benchmark splits are regression references.

### Reviewed training and calibration

When sampling the wild, external, and supplementary corpora, the generator reserves one row per source when the class budget permits. A reviewed JSONL can supply independently confirmed labels for cases rejected by the automatic feature filters. Each row takes `source`, `payload`, `label`, and `split` (`train` or `calibration`). Use a stable upstream source ID and a trained payload label. The optional `is_hard_negative` flag applies to benign examples.

Training rows enter the supervised corpus. Calibration rows fit the neural temperature against the final attack probability, including prototype fusion and open-set scoring. Include benign and attack outcomes in proportions representative of deployment. Repeated calibration observations retain their frequency. The generator checks recorded source groups, percent-decoded content, and exact 128d inputs for overlap before fitting. Keep a third set for the final comparison.

```sh
go run ./cmd/secvec-gen -reviewed-corpus reviewed.jsonl -out-dir ./candidate -skip-comparisons -skip-flow
go run ./examples/04_wild_github_audit -model ./candidate/payload.svmodel -split wild_holdout -show 0
```

Existing models can also use `model.CalibrateAttackTemperature(validation)` and `model.CalibrateNeymanPearsonBiases(validation)` (zero added benign/hard-negative FP constraint), both returning fitted copies. For ingesting 300k–1M+ proprietary or external JSONL logs with Margin-Aware Coreset Dedup (`-coreset-dedup`) and CWE/ATT&CK cross-validation (`cmd/secvec-clean`), see [`docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md`](../docs/DATA_CLEANING_AND_EXPANSION_GUIDE.md).

### HTTP client identity data

The optional client identity corpus contains 129 distinct public User-Agent strings. Its training file contains 14 declared scanner identities and 73 crawler or monitor identities from 67 publisher groups. The other 31 groups contribute 7 scanner and 35 crawler identities to the holdout. Rows include the product name and a zero-based index in the pinned registry. Crawler labels use matching categorized fixtures. Scanner labels identify clients associated with active scanning. The observed string alone cannot authenticate the client or establish hostile intent. [Source registry (MIT)](https://github.com/monperrus/crawler-user-agents/blob/9bb63c8927da01eea29e3ee0c75f9289e7dfaaad/crawler-user-agents.json) · [Category reference](https://github.com/matomo-org/device-detector/blob/7553c89bc9bed626cae97f0fe7e6f6d4fdbef22c/Tests/fixtures/bots.yml) · [Dataset license](../examples/datasets/crawler_identity.LICENSE)

```sh
go run ./cmd/secvec-gen -reviewed-corpus examples/datasets/crawler_identity_train.jsonl -out-dir ./candidate -skip-comparisons -skip-flow
go run ./examples/04_wild_github_audit -dataset examples/datasets/crawler_identity_holdout.jsonl -split wild_holdout -model ./candidate/payload.svmodel -show 0
```

### Interpreting ATT&CK mappings

The five model spaces reference 21 distinct Enterprise technique or sub-technique IDs across 11 tactics. Thirteen of the IDs match a directory in the 353-technique Atomic Red Team snapshot exactly. This comparison measures taxonomy overlap. Detection rates require labeled observations from the relevant sensor. `EnrichATTACK()` distinguishes the predicted family's `technique_basis` from its observed feature evidence and supplies `verification_cn` with corroborating data to collect. For example, a scanner identity can be checked against request history and an authorized scanner inventory. [ATT&CK Enterprise v20.1 data](https://github.com/mitre-attack/attack-stix-data/tree/a8db2f52eb933c9c99060c123e088b3326d3a607/enterprise-attack) · [Atomic Red Team catalog snapshot](https://github.com/redcanaryco/atomic-red-team/tree/a0e3f9bc69fed2fd711bd1f1aa87a40c33482fe6/atomics)

### Additional development checks

```bash
# Run full race-enabled test suite (holdout quality gates, anti-smuggling, C99/Go parity, doc sync)
CGO_ENABLED=1 go test -race -count=1 ./...

# Evaluate 3,554 wild_holdout records, including 200 long-document needles
CGO_ENABLED=1 go run ./examples/04_wild_github_audit -split=wild_holdout

# Run single/multi-core microbenchmarks
CGO_ENABLED=1 go test -run='^$' -bench='Benchmark(Predict2xFastZeroAlloc|Short512|Streaming64K|EdgeGuard)' -benchmem .

# Train custom models, incremental updates, clustering & HTTP/Wire pipelines: see examples/01..05
```
