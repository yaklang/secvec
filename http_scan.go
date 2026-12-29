package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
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
)

// BudgetOrCodingLimit reports whether a coverage gap reflects a configured
// scan/decode limit, reserve contention, or an unavailable content coding
// rather than corrupt wire or container syntax.
func (i HTTPScanIssue) BudgetOrCodingLimit() bool {
	const budget = HTTPFieldLimit | HTTPPayloadLimit | HTTPBodyDecodeLimit |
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

// A Scratch belongs to its compiled program, including when switching backend views.
type httpScanScratch struct {
	program *ragel.Program
	scratch *ragel.Scratch
}

func (s *httpScanScratch) prepare(prog *ragel.Program) {
	if s.program != prog {
		sc, err := prog.NewScratch()
		if err != nil {
			panic(err)
		}
		s.program, s.scratch = prog, sc
	}
}
func (s *httpScanScratch) scan(prog *ragel.Program, data []byte, stats *HTTPScanStats) *ragel.Scratch {
	s.prepare(prog)
	if _, err := prog.ScanStream(data, 0, ragel.StreamOptions{SkipLegacyMaterialize: true}, s.scratch); err != nil {
		panic(err)
	}
	stats.ProtocolCalls++
	stats.ProtocolRegions++
	stats.ProtocolBytes += len(data)
	return s.scratch
}

// Protocol scans only need boolean observations. Keep the flags, never
// the scratch borrowed from a region visitor. Each region is independent
// and there is no sentinel that could match across a boundary.
type httpProtocolFlags [ragel.FlagWords]uint64

func (f *httpProtocolFlags) HasFlag(id ragel.FlagID) bool {
	return id < ragel.MaxFlags && f[id>>6]&(1<<(id&63)) != 0
}

// Optional for versions with compiler-checked flag-only batches. A
// general callback or a syntax observer requires the full region visit.
type rawProtocolScanner interface {
	ScanRawFlags([][]byte, [][ragel.FlagWords]uint64) (ragel.RegionStats, bool)
}

type requestScan struct {
	program  *ragel.Program
	scratch  *ragel.RegionScanner
	receiver ragel.RegionReceiver
	flags    [4][ragel.FlagWords]uint64
	fast     rawProtocolScanner
	parts    [4][]byte
}

func (s *requestScan) receive(out ragel.RegionOutput) {
	dst := &s.flags[out.Index()]
	acts := out.Actions()
	n := s.program.NumFlags()
	for base := 0; base < n; base += 64 {
		var word uint64
		for j := base; j < min(n, base+64); j++ {
			if acts.AnyFlag(ragel.FlagID(j)) {
				word |= 1 << uint(j&63)
			}
		}
		dst[base>>6] = word
	}
}

func (s *requestScan) bind(p *ragel.Program) {
	if s.program != p {
		scanner, err := p.NewRegionScanner()
		if err != nil {
			panic(err)
		}
		if s.scratch != nil {
			s.scratch.Close()
		}
		fast, _ := any(scanner).(rawProtocolScanner)
		*s = requestScan{program: p, scratch: scanner, fast: fast}
		s.receiver = s.receive
	}
}
func (s *requestScan) begin() {
	if err := s.scratch.BeginOptionsOutputs(0, ragel.StreamOptions{SkipLegacyMaterialize: true}, ragel.RegionLimits{}, s.receiver); err != nil {
		panic(err)
	}
}

func (s *requestScan) submit(i int, part []byte) {
	if _, err := s.scratch.Push(i, part); err != nil {
		panic(err)
	}
}

func (s *requestScan) finish(stats *HTTPScanStats) {
	covered, err := s.scratch.Finish()
	if err != nil {
		panic(err)
	}
	stats.addProtocol(covered)
}

func (stats *HTTPScanStats) addProtocol(covered ragel.RegionStats) {
	stats.ProtocolCalls += covered.Batches
	stats.ProtocolRegions += covered.Scanned
	stats.ProtocolBytes += covered.Bytes
}

func (s *requestScan) scanWire(p *ragel.Program, data []byte, stats *HTTPScanStats) *httpProtocolFlags {
	s.bind(p)
	s.begin()
	s.submit(0, data)
	s.finish(stats)
	return (*httpProtocolFlags)(&s.flags[0])
}

func (s *requestScan) scan(path, ua, body, originHost []byte, stats *HTTPScanStats) (pathState, uaState, bodyState, originState *httpProtocolFlags) {
	s.bind(getRulesEngine().http().requestProg)
	var out [4]*httpProtocolFlags
	defer clear(s.parts[:])
	for i, part := range [4][]byte{path, ua, body[:min(len(body), 2048)], originHost} {
		if len(part) > 0 {
			s.parts[i] = part
			out[i] = (*httpProtocolFlags)(&s.flags[i])
		}
	}
	if s.fast != nil {
		if covered, ok := s.fast.ScanRawFlags(s.parts[:], s.flags[:]); ok {
			stats.addProtocol(covered)
			return out[0], out[1], out[2], out[3]
		}
	}
	s.begin()
	for i, part := range s.parts {
		if len(part) > 0 {
			s.submit(i, part)
		}
	}
	s.finish(stats)
	return out[0], out[1], out[2], out[3]
}

// Accumulate a few byte classes while framing names. Each lane fits
// eight bits for names up to 255 bytes. Longer names are ineligible for
// identifier admission, so carries cannot change the decision.
type httpNameShape uint32

const (
	nameUpper httpNameShape = 1
	nameDot   httpNameShape = 1 << 8
	nameLower httpNameShape = 1 << 16
	nameOther httpNameShape = 1 << 24
)

func (s httpNameShape) identifier(n int) bool {
	// Separate type-like identifiers from ordinary labels and opaque
	// cookie prefixes. An operator or escape is not an identifier.
	if n < 6 || n > 255 || (s&0xff00 == 0 && (s&255 < 3 || s&0xff0000 == 0)) {
		return false
	}
	return int(byte(s))+int(byte(s>>8))+int(byte(s>>16))+int(byte(s>>24)) == n
}

type httpIdentifier struct {
	loc  ParamLocation
	name string
	meta httpFieldMeta
}

// Defer identifier admission so a supplementary key cannot consume the
// byte or field quota belonging to a later value. No extra byte scan.
func (b *httpParamBatch) addIdentifier(loc ParamLocation, name string) {
	if n := b.regions.maxFields; n > 0 && len(b.identifiers) >= n-len(b.slots) {
		b.stats.OmittedFields++
		b.stats.mark(HTTPFieldLimit)
		return
	}
	b.identifiers = append(b.identifiers, httpIdentifier{loc, name, b.current})
}

func (b *httpParamBatch) flushIdentifiers() {
	saved := b.current
	for i := range b.identifiers {
		item := &b.identifiers[i]
		b.current = item.meta
		b.current.component, b.current.identifier = httpNameOnly, true
		b.addString(item.loc, item.name, item.name, item.name)
	}
	b.current = saved
	clear(b.identifiers)
	b.identifiers = b.identifiers[:0]
}

func reservedHTTPKey(name []byte) bool {
	switch string(name) {
	case "__proto__", "__type", "constructor", "prototype", "@type":
		return true
	}
	return false
}

var responseTextPlan = plans.CompileResponseText(jsonText)

func (s *httpScanScratch) scanResponse(program *ragel.Program, body []byte, declared ragel.Class, keys []ragel.ResponseKey, stats *HTTPScanStats) ragel.ResponseFacts {
	s.prepare(program)
	v, err := responseTextPlan.Scan(body, declared, keys, program, s.scratch)
	if err != nil {
		panic(err)
	}
	// Empty or padding-only samples do not contribute a protocol region.
	if v.TrimStart < v.TrimEnd {
		stats.ProtocolCalls++
		stats.ProtocolRegions++
		stats.ProtocolBytes += v.End - v.Start
	}
	return v
}
