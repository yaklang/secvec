package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// A name has no authority by itself. The receiver and target must
// occur consecutively in one complete write. Keep exact case and
// require a further property past the shared object.
func sharedReceiver(path morpheme.MemberPath) bool {
	for i := 0; i+1 < path.Len(); i++ {
		if path.Is(i, "__proto__") {
			return true
		}
		if i+2 < path.Len() && (path.Is(i, "constructor") || i == 0 && path.Is(0, "Object")) && path.Is(i+1, "prototype") {
			return true
		}
	}
	return false
}

// A merge or a path-aware binder is a prerequisite for any effect.
// The observation never serves as an independent blocking signal.
func memberWriteDecision(w *morpheme.Workspace) islandDecision {
	hit, ok := w.MatchMemberWrite(sharedReceiver)
	if !ok {
		return propertyDecision(w)
	}
	return islandDecision{family: ClassProtoPollution, start: hit.RawStart, end: hit.RawEnd,
		decoded: hit.Transform != 0, structural: true, contextual: true, recover: true}
}

// Admit a single view only. Compact assignments cannot include layout.
// A one-branch object may include layout but must have no sibling.
// A width fold can hide even the delimiters on the original track.
func memberPathTrack(t ragel.TrackTrimStats, mask [4]uint64, spaces int, wide, transformed bool) bool {
	const member = 1<<':' | 1<<'"'
	if t.FirstByte == '{' && t.LastByte == '}' && mask[0]&member == member && mask[0]&(1<<','|1<<'=') == 0 {
		return true
	}
	if spaces != 0 || mask[0]&(1<<'\r'|1<<'\n'|1<<'\t') != 0 {
		return false
	}
	const brackets = 1<<('['-64) | 1<<(']'-64)
	const widthLead = 1 << (0xef & 63) // UTF-8 lead for fullwidth punctuation
	return mask[0]&(1<<'=') != 0 && (mask[0]&(1<<'.') != 0 || mask[1]&brackets == brackets || wide) ||
		wide && (transformed || mask[3]&widthLead != 0)
}

// A dotted name alone (including a reflection API name) may be ordinary
// documentation. Require different assignments below the same runtime
// receiver. The existence of a server-side binder remains unknown.
func propertyDecision(w *morpheme.Workspace) islandDecision {
	p := w.CompleteLayout().CompletePropertyList()
	if !(p.StartsWith("class", "classLoader") || p.StartsWith("class", "module", "classLoader") || p.StartsWith("class", "protectionDomain", "classLoader")) {
		return islandDecision{}
	}
	lo, hi, view := p.Span()
	return islandDecision{start: lo, end: hi, decoded: view != morpheme.ViewRaw, contextual: true, structural: true, recover: true, family: ClassDeserialization, percentLiteral: p.IsFormatted()}
}

func propertyShape(st *ragel.StreamStats) bool {
	const bind = 1<<'.' | 1<<'='
	const delim = 1<<'&' | 1<<';'
	track := func(mask uint64) bool {
		return mask&bind == bind && mask&delim != 0 && mask&(1<<' '|1<<'\r'|1<<'\n'|1<<'\t'|1<<'"'|1<<'\'') == 0
	}
	return st.BytesTotal <= 3*morpheme.MaxLayoutBytes && (track(st.RawByteMask[0]) || st.HasDecoded && track(st.NormByteMask[0]))
}
