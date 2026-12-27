package secvec

import "github.com/yaklang/minirehs/ragel"

// A relation uses the lane's own half-open coordinates. Attribute
// registers alone are in transport space; translate the joined interval
// exactly once before comparing offsets on a decoded lane.
type trackRelations struct {
	a     ragel.ActionFacts
	tr    ragel.TrackKind
	width int
}

func (r trackRelations) span(id ragel.ChainID) (payloadSpan, bool) {
	if r.a.Chain(r.tr, id).Unfenced == 0 {
		return payloadSpan{}, false
	}
	a, b := r.a.UnfencedSpan(r.tr, id)
	return payloadSpan{id, int(a), int(b)}, a >= 0 && b > a && int(b) <= r.width
}

func (r trackRelations) attribute(regs *payloadRegIDs, total int) (start, end int) {
	end = int(r.a.Register(r.tr, regs.attributeEnd))
	if end == 0 {
		return 0, 0
	}
	start = int(r.a.Register(r.tr, regs.attributeStart))
	if start < 0 || start >= end || end > total || r.a.FenceTransitions(r.tr) != 0 {
		return 0, 0
	}
	return start, end
}

// A compact markup fragment can have the same statistics as minified
// source. Only corroborate it with a call spanning the exact operation
// boundary. Attribute registers are raw offsets even on the decoded track.
func (r trackRelations) attributeCall(regs *payloadRegIDs, ids *payloadChainIDs, total int, coords ragel.DecodedCoordinates) bool {
	a, z := r.attribute(regs, total)
	if z == 0 {
		return false
	}
	call, ok := r.span(ids.xssDirectCall)
	if !ok {
		return false
	}
	i, j := call.from, call.to
	if r.tr == ragel.TrackDecoded {
		i, j = coords.Original(i, j)
	}
	return a < i && i < z && z <= j
}

// Require the path chain to reach the sensitive target at the very end
// of this argument. A traversal on an unrelated path cannot corroborate it.
func (r trackRelations) boundPath(ids *payloadChainIDs) bool {
	file, ok := r.span(ids.pathSensitiveFile)
	if !ok || file.to != r.width {
		return false
	}
	span, ok := r.span(ids.pathDotDotMulti)
	if !ok || span.from >= file.from || span.to != file.to {
		return false
	}
	hop, ok := r.span(ids.pathDotDotSingle)
	// The last separator can be part of either token or both. Do not
	// inherit the wider chain gap here, even for a one-byte space.
	return ok && hop.from == span.from && (hop.to == file.from || hop.to == file.from+1)
}
