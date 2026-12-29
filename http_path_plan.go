package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

type httpPathProjection struct {
	proxy          bool
	facts          ragel.PathFacts
	upload, normal scalarProof
}

var dotlessAlphabet = ragel.BuildByteSetMask("/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

// Once per path, independent of segment count. Require complete path
// facts even if a consumer has only one segment on hand.
func (s *httpWireIntegrityState) simplePath() bool {
	p := &s.path.facts
	return p.Bytes > 0 && p.Bytes == len(s.reqPath) && p.Bytes <= 512 && s.reqPath[0] == '/' &&
		p.Seen&(1<<vecplan.PathDoubleSlash) == 0 && p.Mask[2]|p.Mask[3]|p.Mask[0]&^dotlessAlphabet[0]|p.Mask[1]&^dotlessAlphabet[1] == 0
}

func (p *httpPathProjection) protocol(dst *httpProtocolFlags, f *httpPathFlagIDs) {
	v := &p.facts
	set := func(id ragel.FlagID) { dst[id>>6] |= 1 << (id & 63) }
	if v.Last&(1<<vecplan.PathStatic) != 0 {
		set(f.staticExt)
	}
	if v.Seen&(1<<vecplan.PathAuth) != 0 {
		set(f.authLogin)
	}
	if v.Seen&(1<<vecplan.PathBulk) != 0 {
		set(f.bulkExport)
	}
	if v.Seen&(1<<vecplan.PathUpload) != 0 {
		set(f.upload)
	}
	if v.Seen&(1<<vecplan.PathRPC) != 0 {
		set(f.webhookRPC)
	}
	if v.Seen&(1<<vecplan.PathAdmin) != 0 {
		set(f.admin)
	}
	if v.Seen&(1<<vecplan.PathDebug) != 0 {
		set(f.debugProbe)
	}
	if v.Seen&(1<<vecplan.PathMetrics) != 0 {
		set(f.debugMetrics)
	}
	if v.Seen&(1<<vecplan.PathComment) != 0 {
		set(f.commentGap)
	}
	known := v.Counts[1]
	if v.WindowLast&(1<<vecplan.PathKnownEnd) != 0 {
		known++
	}
	if v.Counts[0] > known || v.WindowLast&(1<<vecplan.PathSensitiveSuffix|1<<vecplan.PathSensitiveComposite) != 0 ||
		v.WindowSeen&(1<<vecplan.PathSensitiveContains) != 0 {
		set(f.sensitive)
	}
}

// Each directory occurrence is classified once. Only the final filename
// proof needs to consume the projected byte set and upload context.
func (p *httpPathProjection) commit(v ragel.PathFacts, raw []byte, screen bool) {
	p.facts = v
	if !screen || len(raw) < 4 || len(raw) > 512 || raw[0] != '/' {
		return
	}
	if len(raw) >= 10 && v.Exports&(1<<(vecplan.PathUploadContext-1)) != 0 {
		if p.proxy {
			raw = raw[1:]
		}
		p.upload = uploadFilenameMasked(raw, false, &v.Mask)
	}
}

func pathBase64Candidate(seg *ragel.PathSegment) bool {
	n := seg.End - seg.Start
	return n >= 12 && n <= 2048 && seg.EncodedText && (seg.Padded || seg.Tags&(plans.PathB64Upper|plans.PathB64Lower) == plans.PathB64Upper|plans.PathB64Lower)
}

func hostAuthoritySegment(b []byte, e *ragel.PathSegment) bool {
	if len(b) < 4 {
		return false
	}
	if e.Classes&(vecplan.PathIPv6Left|vecplan.PathIPv6Right) == vecplan.PathIPv6Left|vecplan.PathIPv6Right && e.Tags&plans.PathColon != 0 {
		return true
	}
	if e.First >= '0' && e.First <= '9' && (e.Tags&plans.PathDot != 0 || e.Classes&vecplan.PathHexHost != 0) {
		s, r := scoreObfuscatedNumericHost(b)
		return s > 0 || r > 0
	}
	return false
}

// Account for the path in the logical protocol batch. Its flags are
// already final; the remaining regions never receive these bytes.
func (s *requestScan) projected(p *httpPathProjection, ua, body, origin []byte, stats *HTTPScanStats) (pathState, uaState, bodyState, originState *httpProtocolFlags) {
	before := stats.ProtocolCalls
	if len(ua) != 0 || len(body) != 0 || len(origin) != 0 {
		_, uaState, bodyState, originState = s.scan(nil, ua, body, origin, stats)
	}
	if p.facts.Bytes > 0 {
		if stats.ProtocolCalls == before {
			stats.ProtocolCalls++
		}
		stats.ProtocolRegions++
		stats.ProtocolBytes += p.facts.Bytes
		pathState = (*httpProtocolFlags)(&s.flags[0])
		clear(pathState[:])
		p.protocol(pathState, &getRulesEngine().http().pathFlags)
	}
	return
}

// A separately framed path starts with no projected directories. Both
// entry points consume the same segment and whole-path facts.
func normalizePathInto(rawPath, reqBase []byte, reqStr string, tplBuf []byte, pb *httpParamBatch) ([]byte, int, int) {
	var cursor ragel.PathBatch
	_ = cursor.Reset(plans.RequestPath())
	return normalizePathPrefix(rawPath, reqBase, reqStr, tplBuf, pb, &cursor)
}
