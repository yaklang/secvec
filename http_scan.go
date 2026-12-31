package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// HTTPScanIssue identifies a coverage gap, independently of the verdict.
// Multiple bits can apply to a single request. No request text is retained.
type HTTPScanIssue uint32

const (
	HTTPAmbiguousTarget HTTPScanIssue = 1 << iota
	HTTPMalformedHeader
	HTTPBodyLengthMismatch
	HTTPFramingConflict
	HTTPTransferCoding
	HTTPChunkFraming
	HTTPContentCoding
	HTTPCharsetError
	HTTPMultipartFraming
	HTTPJSONFraming
	HTTPRPCFraming
	HTTPFieldLimit
	HTTPPayloadLimit
	HTTPBodyDecodeLimit
	HTTPFieldDecodeLimit
	HTTPSelectionLimit // only returned by HTTPRegionReport.CoverageIssues
	HTTPMediaLimit
	HTTPInputMissing      // offline record has no request bytes to pass to the detector
	HTTPUnsupportedCoding // coding unavailable, distinct from a corrupt supported stream
	HTTPJSONDepthLimit    // JSON stack exhausted, also sets HTTPJSONFraming
	HTTPBulkBusy          // reserve busy during a scan with HTTPPayloadLimit
	HTTPExpressionLimit   // local grammar exceeded its stack budget
)

// BudgetOrCodingLimit reports whether a coverage gap reflects a configured
// scan/decode limit, reserve contention, or an unavailable content coding
// rather than corrupt wire or container syntax.
func (i HTTPScanIssue) BudgetOrCodingLimit() bool {
	const budget = HTTPExpressionLimit | HTTPFieldLimit | HTTPPayloadLimit | HTTPBodyDecodeLimit |
		HTTPFieldDecodeLimit | HTTPSelectionLimit | HTTPMediaLimit |
		HTTPUnsupportedCoding | HTTPJSONDepthLimit | HTTPBulkBusy
	return i&budget != 0
}

// ProtocolOrContainerGap reports whether a coverage gap reflects wire framing,
// corrupt supported content coding, malformed container syntax, or missing
// capture bytes. Pure unsupported-coding and pure JSON depth-cap markers do
// not count as corrupt syntax unless paired with another framing defect.
func (i HTTPScanIssue) ProtocolOrContainerGap() bool {
	const framing = HTTPAmbiguousTarget | HTTPMalformedHeader | HTTPBodyLengthMismatch |
		HTTPFramingConflict | HTTPTransferCoding | HTTPChunkFraming |
		HTTPCharsetError | HTTPMultipartFraming | HTTPRPCFraming | HTTPInputMissing
	corruptCoding := i&HTTPContentCoding != 0 && i&HTTPUnsupportedCoding == 0
	malformedJSON := i&HTTPJSONFraming != 0 && i&HTTPJSONDepthLimit == 0
	return i&framing != 0 || corruptCoding || malformedJSON
}

// HTTPScanStats describes one dissection. Byte counts are input lengths to
// each stage, not CPU memory traffic. Derived bytes and the payload stage
// are reported separately from the HTTP program.
type HTTPScanStats struct {
	// ParameterText covers only field programs run inside pair framing.
	// It is independent of model scores and protocol region counts.
	ParameterText, CookieText vecplan.TextStats
	// Cookie names use exact, case-sensitive spelling across request headers.
	// Fragments lack a usable name/value boundary. Anomalies count pairs
	// with a non-token name or unmatched edge quotes. These are structural
	// observations only. Saturating the duplicate index never drops a field.
	CookieFragments, CookieAnomalies, CookieDuplicates int
	CookieNamesIncomplete                              bool
	// SetCookie counters describe response syntax only. Attributes count
	// nonempty parts. Duplicates cover configured, case-insensitive names
	// within one header. Anomalies count malformed parts, not verdicts.
	SetCookieFields, SetCookieAttributes, SetCookieDuplicateAttributes, SetCookieAnomalies int
	// Incomplete records framing errors, truncated bodies and decoder limits.
	Incomplete bool
	// Issues excludes selection, which happens after scanning.
	Issues                   HTTPScanIssue
	InputBytes, DecodedBytes int
	// UnfoldedHeaders counts recovered field values. This is still
	// a protocol anomaly. UnfoldedBytes is included in DecodedBytes.
	UnfoldedHeaders, UnfoldedBytes int
	// JSONRecordBreaks counts additional root containers started under
	// the explicit JSONContainers contract. It does not certify their
	// completeness. Consult Issues even when a boundary was recognized.
	JSONRecordBreaks int
	// Base64JSONBytes counts the encoded body bytes of a recognized
	// envelope. Its output contributes to DecodedBytes.
	Base64JSONBytes int
	// RestoredBinaryBytes counts the supplied UTF-8 bytes before the
	// lossless inverse of Latin-1 record export. Entity offsets are decoded.
	RestoredBinaryBytes int
	// ProtobufPart marks a verified part in a reconstructed record.
	ProtobufPart bool
	// Nonstandard tokens seen under the configured outer JSON contract.
	// These counters do not imply a valid or fully scanned document.
	JSONSingleQuoted, JSONBareKeys int

	// Smuggling and TrustHeaders expose parser-differential smuggling signals
	// and XFF/Real-IP/Forwarded/Host/Routing header poisoning flags observed on the wire.
	Smuggling    HTTPSmugglingFlags
	TrustHeaders HTTPTrustHeaderFlags

	// Protocol-specific structural observations and anti-padding completeness metrics.
	GraphQLFlags             HTTPGraphQLFlags
	XMLFlags                 HTTPXMLFlags
	GhostBits                uint16
	SerializedContent        SerializedContentFlags
	JWT                      JWTObservations
	DeclaredCodingMismatches int
	HPPMergedGroups          int
	ProtoSkippedBinaryBlobs  int
	OmittedSentinelBytes     int
	PaddingBypassHits        int
	SentinelDecodes          int
	SentinelCapped           bool

	// Calls count ScanStream or ScanStreamBatch submissions. One call can
	// contain multiple disjoint regions. Additional MIME parts or duplicate
	// Origin headers may require separate submissions.
	ProtocolCalls, ProtocolRegions, ProtocolBytes int

	// MediaBytes is the subset of ProtocolBytes inspected for embedded
	// scripts in recognized media. MediaParts counts such file regions.
	MediaParts, MediaBytes int

	// InputFields includes fast scalars and overflow candidates. ScalarFields
	// counts fallbacks to segmented embedding. Their internal scans are not
	// part of PayloadBatches. BatchedFields and PayloadBatches include
	// fields evaluated in batches using a shared projection for
	// identical values.
	InputFields, PayloadBatches, BatchedFields, ScalarFields, PayloadBytes int
	// ProjectedFields is the subset of InputFields committed from the
	// protocol cursor. These bytes do not enter the Payload batch.
	ProjectedFields, ProjectedBytes int

	// Trivial cookie filtering precedes overflow. Of the overflow candidates,
	// OmittedFields exceed the byte/count budgets, SummarizedFields were
	// embedded but ranked outside the retained top three per location.
	FilteredCookies, OverflowFields, SummarizedFields, OmittedFields int
}

// Overflow is a per-location admission ordinal, distinct from an
// omission. Projected spill rows use the same committed column as their
// peers. The protocol cursor has already enforced the actual byte limits.
func (b *httpParamBatch) recordParameter(loc ParamLocation, container uint8, width int) {
	q := &b.budget[locationIndex(loc)]
	q.fields++
	q.bytes += width
	limit := 48
	if loc == LocCookie || container == httpJSON {
		limit = 24
	}
	if q.fields > limit {
		b.stats.OverflowFields++
	}
	b.stats.ProjectedFields++
	b.stats.ProjectedBytes += width
	b.stats.PayloadBytes += width
}

func (s *HTTPScanStats) cookieContext(c CookieContext) {
	s.CookieFragments = c.Fragments
	s.CookieDuplicates = c.Duplicates
	s.CookieAnomalies = c.Anomalies
	s.CookieNamesIncomplete = c.DuplicateUnknown != 0
}

func (s *HTTPScanStats) mark(issue HTTPScanIssue) {
	s.Issues |= issue
	s.Incomplete = true
}

// ProtocolAnomaly reports observed HTTP framing discrepancies separately
// from attack intent and scan completeness. A short capture can explain
// a length mismatch. Recovered folds, extra JSON documents and Base64
// envelopes remain observable after successful field scanning. Apply
// the service's protocol policy independently of the attack decision.
func (s *HTTPScanStats) ProtocolAnomaly() bool {
	const wire = HTTPMalformedHeader | HTTPFramingConflict | HTTPBodyLengthMismatch | HTTPChunkFraming
	return s.Issues&wire != 0 || s.Smuggling != 0 || s.DeclaredCodingMismatches != 0 || s.UnfoldedHeaders != 0 || s.JSONRecordBreaks != 0 || s.Base64JSONBytes != 0 ||
		s.JSONSingleQuoted != 0 || s.JSONBareKeys != 0 || s.RestoredBinaryBytes != 0 || s.ProtobufPart
}

// VerifiedBusinessRead reports scan coverage before Top-K selection.
// A tail sentinel cannot recover missing semantic coverage. Use
// HTTPRegionReport.VerifiedBusinessRead for the result after selection.
func (s *HTTPScanStats) VerifiedBusinessRead() bool {
	return !s.Incomplete && s.Issues == 0 && s.OmittedFields == 0 && !s.SentinelCapped
}

// SentinelSwept reports completion of the bounded check over omitted
// values. This is independent of the decision and of full coverage.
func (s *HTTPScanStats) SentinelSwept() bool {
	return s.OmittedFields > 0 && s.OmittedSentinelBytes > 0 && !s.SentinelCapped
}

// ScanStats returns a snapshot for the last call using this workspace.
func (ws *FlowWorkspace) ScanStats() HTTPScanStats { return ws.scratch.batch.stats }

// Protocol scans only need boolean observations. Keep the flags, never
// the scratch borrowed from a region visitor. Each region is independent
// and there is no sentinel that could match across a boundary.
type httpProtocolFlags [ragel.FlagWords]uint64

func (f *httpProtocolFlags) HasFlag(id ragel.FlagID) bool {
	return id < ragel.MaxFlags && f[id>>6]&(1<<(id&63)) != 0
}

// The parser commits half-open source envelopes. A bad origin must never
// be clipped into evidence for a different occurrence.
func (s *HTTPScanStats) validEnvelope(start, end, width int) bool {
	if start >= 0 && start <= end && end <= width {
		return true
	}
	s.Incomplete = true
	s.OmittedFields++
	return false
}

// An available prefix and a zero missing-reason mask do not prove model
// readiness. This check runs before aggregation, scoring and Top-K.
func (s *HTTPScanStats) rejectGap(state FieldState, complete bool) bool {
	if state != FieldPartial && state != FieldIncomplete && (complete || state != FieldReady && state != FieldConstant) {
		return false
	}
	s.Incomplete = true
	s.OmittedFields++
	return true
}
