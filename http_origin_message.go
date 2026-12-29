//go:build minirehs_regions

package secvec

import (
	"strings"

	"github.com/yaklang/minirehs/ragel"
)

// A browser's same-origin diagnostic quotes two origins in a JSON
// string. Neither is a navigation target. This proof explains only the
// individual value. Normal completeness, conflict and sibling checks
// still apply to the request.
var (
	originMsgKeySuffixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "Error"},
				{ID: 0, Text: "Message"},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	originMsgDOMExceptionPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "SecurityError (DOM Exception 18)", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
)

func verifiedOriginMessageOutput(f httpParamRef, m *httpFieldMeta, out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, e *payloadRulesEngine, v *PVec2x) bool {
	const hints = timeHints | 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubOpenRedirect-24)
	if f.loc != LocBody || m.container != httpJSON || m.component != httpValueOnly || m.filename || m.literal || m.noTrack ||
		m.identifier || m.broken || m.conflict || m.truncated || m.overflow ||
		out.Width() != len(f.value) || len(f.value) < 64 || len(f.value) > 768 || st.BytesTotal != len(f.value) || st.HighBytes != 0 || st.Backslashes != 4 ||
		st.HasDecoded || st.HasFences || st.Ctrls != 0 || st.HTMLEntCount != 0 || st.HexUniEsc != 0 ||
		v[Dim2xSubURLAuthorityRisk] > 0 || !singleFamily(v[:], hints) || isNavigationOrURLTarget(f.name) ||
		v[DimPrimSSRFNetScheme] >= .5 || v[DimPrimSQLFunc] >= .5 || v[Dim2xSubSQLiTimeError] >= .5 ||
		acts.Flag(ragel.TrackRaw, e.flags.internalSSRFHost) || acts.Flag(ragel.TrackRaw, e.flags.oastCanaryHost) ||
		acts.Chain(ragel.TrackRaw, e.ids.openRedirect).Hits != 0 || acts.Chain(ragel.TrackRaw, e.ids.sqlTimeBlind).Hits != 0 {
		return false
	}
	name := strings.TrimSuffix(f.name, "s")
	return (name == "error" || name == "message" || originMsgKeySuffixPlan.MatchSuffixString(name) != 0) && browserOriginMessage(f.value)
}

func browserOriginMessage(s string) bool {
	// A DOMException may include its standardized name and error code.
	if prefix, rest, ok := strings.Cut(s, ": "); ok && originMsgDOMExceptionPlan.MatchExactString(prefix) != 0 {
		s = rest
	}
	const quote = `\"`
	s, ok := strings.CutPrefix(s, "Blocked a frame with origin "+quote)
	if !ok {
		return false
	}
	first, rest, ok := strings.Cut(s, quote+" from accessing a frame with origin "+quote)
	if !ok {
		return false
	}
	second, suffix, ok := strings.Cut(rest, quote)
	if !ok || strings.TrimSuffix(suffix, ".") != ". Protocols, domains, and ports must match" && suffix != "." {
		return false
	}
	return !ragel.EqualFoldASCIIString(first, second) && diagnosticOrigin(first) && diagnosticOrigin(second)
}

func diagnosticOrigin(s string) bool {
	host, ok := strings.CutPrefix(s, "https://")
	if !ok {
		host, ok = strings.CutPrefix(s, "http://")
	}
	return ok && simpleDNSName([]byte(host))
}
