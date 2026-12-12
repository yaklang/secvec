package secvec

import "github.com/yaklang/minirehs/ragel"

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
)

// HTTPScanStats describes one dissection. Byte counts are input lengths to
// each stage, not CPU memory traffic. Derived bytes and the payload stage
// are reported separately from the HTTP program.
type HTTPScanStats struct {
	// Incomplete records framing errors, truncated bodies and decoder limits.
	Incomplete bool
	// Issues excludes selection, which happens after scanning.
	Issues                   HTTPScanIssue
	InputBytes, DecodedBytes int

	// Calls count ScanStream or ScanStreamBatch submissions. One call can
	// contain multiple disjoint regions. Additional MIME parts or duplicate
	// Origin headers may require separate submissions.
	ProtocolCalls, ProtocolRegions, ProtocolBytes int

	// MediaBytes is the subset of ProtocolBytes inspected for embedded
	// scripts in recognized media. MediaParts counts such file regions.
	MediaParts, MediaBytes int

	// InputFields includes fast scalars and overflow candidates. ScalarFields
	// counts fallbacks to segmented embedding. Their internal scans are not
	// part of PayloadBatches.
	InputFields, PayloadBatches, BatchedFields, ScalarFields, PayloadBytes int

	// Trivial cookie filtering precedes overflow. Of the overflow candidates,
	// OmittedFields exceed the byte/count budgets, SummarizedFields were
	// embedded but ranked outside the retained top three per location.
	FilteredCookies, OverflowFields, SummarizedFields, OmittedFields int
}

func (s *HTTPScanStats) mark(issue HTTPScanIssue) {
	s.Issues |= issue
	s.Incomplete = true
}

// ScanStats returns a snapshot for the last call using this workspace.
func (ws *FlowWorkspace) ScanStats() HTTPScanStats { return ws.scratch.batch.stats }

// A Scratch belongs to its compiled program, including when switching backend views.
type httpScanScratch struct {
	program *ragel.Program
	scratch *ragel.Scratch
}

func (s *httpScanScratch) scan(prog *ragel.Program, data []byte, stats *HTTPScanStats) *ragel.Scratch {
	if s.program != prog {
		sc, err := prog.NewScratch()
		if err != nil {
			panic(err)
		}
		s.program, s.scratch = prog, sc
	}
	if _, err := prog.ScanStream(data, 0, ragel.StreamOptions{SkipLegacyMaterialize: true}, s.scratch); err != nil {
		panic(err)
	}
	stats.ProtocolCalls++
	stats.ProtocolRegions++
	stats.ProtocolBytes += len(data)
	return s.scratch
}

// Each distinct HTTP region is submitted once. Ragel gives every region
// separate state, coalescing eligible regions into one C call. Do not join
// slices with a sentinel. Every possible byte can occur in a request.
type requestScan struct {
	program *ragel.Program
	states  [4]*ragel.Scratch
}

func (s *requestScan) scan(path, ua, body, originHost []byte, stats *HTTPScanStats) (pathState, uaState, bodyState, originState *ragel.Scratch) {
	p := getRulesEngine().requestProg
	if s.program != p {
		*s = requestScan{program: p}
	}
	var inputs [4][]byte
	n := 0
	for i, part := range [4][]byte{path, ua, body[:min(len(body), 2048)], originHost} {
		if len(part) == 0 {
			continue
		}
		if s.states[n] == nil {
			sc, err := p.NewScratch()
			if err != nil {
				panic(err)
			}
			s.states[n] = sc
		}
		switch i {
		case 0:
			pathState = s.states[n]
		case 1:
			uaState = s.states[n]
		case 2:
			bodyState = s.states[n]
		case 3:
			originState = s.states[n]
		}
		inputs[n] = part
		n++
		stats.ProtocolBytes += len(part)
	}
	if n > 0 {
		if err := p.ScanStreamBatch(inputs[:n], 0, ragel.StreamOptions{SkipLegacyMaterialize: true}, s.states[:n]); err != nil {
			panic(err)
		}
		stats.ProtocolCalls++
		stats.ProtocolRegions += n
	}
	return
}

// Collect key syntax while finding the first '='. This replaces one complete
// Ragel invocation per key. Keep a six-byte rolling ASCII window so case
// folding never allocates and substrings crossing the key boundary cannot hit.
type httpKeyState struct {
	window     uint64
	suspicious bool
}

func (k *httpKeyState) step(c byte) {
	if k.suspicious {
		return
	}
	switch c {
	case ' ', '\t', '/', '%', '=', '<', '>', '\'', '"', '`', '$', '{', '}', '(', ')', ';', '|', '\\':
		k.suspicious = true
	default:
		k.window = k.window<<8 | uint64(asciiLowerLUT[c])
		k.suspicious = keyWindowHit(k.window)
	}
}

func keyWindowHit(w uint64) bool {
	// "..", "union", "select" in network byte order.
	return uint16(w) == 0x2e2e || w&0xffffffffff == 0x756e696f6e || w&0xffffffffffff == 0x73656c656374
}

func reservedHTTPKey(name []byte) bool {
	switch string(name) {
	case "__proto__", "__type", "constructor", "prototype", "@type":
		return true
	}
	return false
}
