//go:build minirehs_regions

package secvec

import (
	"unicode"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A quoted list can contain several escaped item boundaries that the
// historical normalizer also counts as path evasion. The request still
// retains this observation in Signals. Resolve it only if the list is
// retained, unique and accounts for the entire cue count before top-K.
func (w *HTTPRegionWorkspace) isolatedLabelList(report *HTTPRegionReport, hit bool) bool {
	c := &w.context
	if c.readHit || c.cues > 1 || c.telemetry.active {
		return false
	}
	var found bool
	for j := range report.Fields {
		f := &report.Fields[j]
		if f.Identifier {
			continue
		}
		v := &f.Vector
		if !w.views.fields[f.Index].encodedLabels || f.Location == LocCookie {
			if f.Rank >= minHTTPValueRank || v[DimHTTPParamRisk] >= minHTTPValueRisk {
				return false
			}
			continue
		}
		if found || v[DimHTTPParamRepeated] != 0 || v[DimHTTPParamComplete] == 0 ||
			v[DimHTTPParamContainerConflict] != 0 || v[DimHTTPParamIncomplete] != 0 ||
			(v[DimHTTPParamRisk] >= minHTTPValueRisk) != (c.cues == 1) ||
			c.cues == 0 && hit {
			return false
		}
		found = true
	}
	return found
}

// A percent-decoded field can contain a quoted list of identifiers, or
// a localized record. The legacy normalization also folds some separators
// and Unicode escapes inside these strings. Verify the original field
// layer independently, before those lossy substitutions. Never materialize
// the list or accept an explanation based only on escape counts.
const (
	labelStart = iota
	listStart
	listSlash
	listQuote
	listItem
	listEndSlash
	listEndQuote
	listSeparator
	listClose
	listDone
	recordStart
	recordOpenKey
	recordKey
	recordEndKey
	recordColon
	recordOpenValue
	recordFirst
	recordText
	recordPunctuation
	recordEscape
	recordSeparator
	recordClose
	recordDone
	labelInvalid
)

const (
	labelPhase = iota
	labelEnd
	labelCount
	labelEscapes
	labelSpaces
	labelKeys
)

func reduceLabels(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
	state := r[labelPhase]
	if state == labelInvalid {
		return
	}
	r[labelPhase] = labelInvalid
	gap := uint64(t.Start()) - r[labelEnd]
	r[labelEnd] = uint64(t.End())
	if gap != 0 {
		// The completed summary independently excludes tabs and line breaks.
		if state != recordText && state != recordFirst && state != recordPunctuation {
			return
		}
		r[labelSpaces] += gap
	}
	c, _ := t.Symbol()
	if state >= eventKeyQuote {
		reduceEventLabel(r, t, state, c)
		return
	}
	switch state {
	case labelStart:
		switch c {
		case '"':
			r[labelPhase] = listStart
		case '[':
			r[labelPhase] = recordStart
		case '{':
			r[labelPhase] = eventKeyQuote
		}
		return
	case listStart:
		if c != '[' {
			return
		}
	case listSlash, listEndSlash:
		if c != '\\' {
			return
		}
	case listQuote, listEndQuote, listClose, recordOpenKey, recordEndKey, recordOpenValue:
		if c != '"' {
			return
		}
	case listItem:
		if !t.ASCIIIdentifier() {
			return
		}
		r[labelCount]++
	case listSeparator:
		if c == ',' {
			r[labelPhase] = listSlash
			return
		}
		if c != ']' {
			return
		}
	case recordStart:
		if c != '{' {
			return
		}
	case recordKey:
		if !acceptLabelKey(r, t, labelKeys) {
			return
		}
	case recordColon:
		if c != ':' {
			return
		}
	case recordFirst, recordText, recordPunctuation:
		switch {
		case t.ASCIIIdentifier():
			r[labelPhase] = recordText
		case c == '\\':
			r[labelPhase] = recordEscape
		case state != recordFirst && c == '"':
			r[labelPhase] = recordSeparator
		case state == recordText && (c == '-' || c == '.'):
			r[labelPhase] = recordPunctuation
		}
		return
	case recordEscape:
		u, ok := t.UnicodeUnit()
		if ok && u >= 128 && t.ASCIIIdentifier() && unicode.IsLetter(rune(u)) {
			r[labelEscapes]++
			r[labelPhase] = recordText
		}
		return
	case recordSeparator:
		if c == ',' {
			r[labelPhase] = recordOpenKey
			return
		}
		if c != '}' {
			return
		}
	case recordClose:
		if c != ']' {
			return
		}
	default:
		// Includes any token following a complete record.
		return
	}
	r[labelPhase] = state + 1
}

// WordID is exact for short ASCII words and folds case. Unknown or
// duplicate keys prevent a proof, including when the register bank is full.
func acceptLabelKey(r *ragel.TokenRegisters, t ragel.SyntaxToken, first uint64) bool {
	id := t.WordID()
	last := first + r[labelCount]
	if id == 0 || last >= uint64(len(r)) {
		return false
	}
	for _, old := range r[first:last] {
		if old == id {
			return false
		}
	}
	r[last] = id
	r[labelCount]++
	return true
}

func verifiedLabels(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, v *PVec2x) bool {
	s := &sc.Stats
	if m.argument != ragel.SyntaxJSON || m.noTrack || m.truncated || m.broken || m.conflict || m.overflow || m.identifier ||
		m.filename || m.literal || m.component != httpValueOnly || isNavigationTarget(f.name) ||
		s.BytesTotal != len(f.value) || s.BytesTotal > fieldplan.MaxArgumentBytes || !s.HasDecoded || s.HighBytes != 0 || s.Ctrls != 0 ||
		s.NullBytes != 0 || s.NormByteMask[0]&1 != 0 || s.NestedLayers > 2 || s.HTMLEntCount != 0 || s.B64Len != 0 ||
		s.CommentHits != 0 || s.HasFences || s.Freq['\\'] != 0 ||
		!singleFamily(v[:], 1<<(Dim2xEvasionPackerObfusc-24)) ||
		sc.TrackActiveChainWords(ragel.TrackRaw) != [ragel.DirtyChainWords]uint64{} ||
		sc.TrackActiveChainWords(ragel.TrackDecoded) != [ragel.DirtyChainWords]uint64{} {
		return false
	}
	field, r := sc.FieldSyntax(), sc.FieldReduction()
	if !nativeFieldMapped(field, ragel.FieldPercent) || r == nil {
		return false
	}
	p := field.Summary
	if p.Bytes != r[labelEnd] || uint64(p.Processed) != p.Bytes || p.Tabs != 0 || p.Newlines != 0 || int(field.Changes) != int(s.Freq['%']) ||
		int(p.Processed)+int(field.Changes)*2 != s.BytesTotal {
		return false
	}
	if a, b, ok := field.RawRange(0, p.Processed); !ok || a != 0 || int(b) != s.BytesTotal {
		return false
	}
	switch r[labelPhase] {
	case listDone:
		return (f.loc == LocQuery || f.loc == LocBody && m.container == httpForm) && r[labelCount] >= 3 &&
			s.EvasionUnicodeHits >= 2 && s.HexUniEsc == s.EvasionUnicodeHits && s.NormValidUTF8 &&
			s.NormByteMask[0]&0xffffffff == 0 && s.NormByteMask[1]>>63 == 0 &&
			(v[Dim2xEvasionPackerObfusc] == 0 || v[Dim2xEvasionPackerObfusc] == .92)
	case recordDone:
		g := &p.JSON
		return f.loc == LocCookie && r[labelCount] >= 2 && r[labelSpaces] != 0 && r[labelEscapes] >= 5 &&
			g.Status == ragel.SyntaxComplete && g.Recoveries == 0 && g.Arrays == 1 && g.Objects == 1 &&
			uint64(g.Pairs) == r[labelCount] && uint64(g.UnicodeEscapes) == r[labelEscapes] && g.Escapes == g.UnicodeEscapes &&
			s.HexUniEsc >= 5 && s.EvasionUnicodeHits == 0 && v[Dim2xEvasionPackerObfusc] == .92
	}
	return false
}
