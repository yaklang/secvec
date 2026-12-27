//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

// The telemetry syntax admits dots in a key and uses a different
// fingerprint from regular form fields. Both are projected at the same
// key transition. Values retain their exact on-the-wire spelling.
var cookieAssignmentPlan = func() *ragel.FormPlan {
	var table [256]byte
	for i := range table {
		table[i] = byte(i) | 0x20
	}
	return formFields.WithAssignments(fieldAssignments.WithKeyMap(table))
}()

type assignmentShape uint8

const (
	assignmentsObserved assignmentShape = 1 << iota
	assignmentPlain
	assignmentSimple
	assignmentDistinct
	assignmentValidLabels
)

// Inspect a single spelling. Key, value and separator spans, token
// classes, raw space tags and both key hashes come from one cursor.
// Compare at most 48 key fingerprints. A collision suppresses the
// corresponding shortcut; it never proves equality or permits a field.
func inspectCookieAssignments(b []byte, labels bool, eng *payloadRulesEngine, out *assignmentProjection) assignmentShape {
	cur := cookieAssignmentPlan.Read(b)
	var field ragel.FormPair
	var r assignmentRecord
	var hashes [48]uint32
	count := 0
	distinct, valid := true, true
	for cur.Next(&field, nil) {
		a := cur.Assignment()
		r.observe(&field, a, len(b))
		width := field.Equal - field.Start
		if labels && valid {
			if width <= 0 {
				valid = false
			} else if a.ValueTags&assignmentSpace != 0 {
				v := b[field.Equal+1 : field.End]
				valid = isWeekdayPrefixASCII(v) || eng != nil && allIdentRunsPassEngine3Gram(v, eng)
			}
		}
		if !distinct {
			continue
		}
		if width <= 0 || width > 48 || count == len(hashes) || a.KeyTags&assignmentNonLabel != 0 ||
			a.KeyClass&(assignmentVerb|assignmentLength) != 0 {
			distinct = false
			continue
		}
		if a.ValueTags&(1<<hppEq) != 0 {
			val := b[field.Equal+1 : field.End]
			if !(bytes.HasPrefix(val, []byte("https://")) || bytes.HasPrefix(val, []byte("http://"))) {
				distinct = false
				continue
			}
			m := computeBytePresenceMask(val)
			if !(*referenceField)(nil).publicHTTP(val, &m, urlQuerySpaces) {
				distinct = false
				continue
			}
		}
		for _, h := range hashes[:count] {
			if h == a.MappedHash {
				distinct = false
				break
			}
		}
		hashes[count] = a.MappedHash
		count++
	}
	// The list projection expects the canonical unwrapped field. Prefix
	// removal or whitespace trimming would change its offsets.
	if out != nil && len(b) > 0 && b[0] != '?' && len(trimScalar(b)) == len(b) {
		out.pairs = r
		out.ready = true
	}
	flags := assignmentsObserved
	if r.plain(0) {
		flags |= assignmentPlain
		if !r.invalid && !r.extraEqual {
			flags |= assignmentSimple
		}
	}
	if distinct && count > 0 {
		flags |= assignmentDistinct
	}
	if valid && labels {
		flags |= assignmentValidLabels
	}
	return flags
}

// A projection belongs to one complete field and one spelling.
// Never share an answer with a quoted interior or a different decode.
type cookieViewFacts struct {
	assignments             assignmentShape
	fileKnown, fileEvidence bool
	pathKnown, pathEvidence bool
}

func (w *HTTPRegionWorkspace) cookieLane(index int, sc *ragel.Scratch, view []byte, decoded bool) *cookieViewFacts {
	if w.postCache.index != index || sc == nil || sc != w.embed.sc || len(view) == 0 ||
		uint(index) >= uint(len(w.frame.batch.rawSlices)) || w.views.fields[index].truncated {
		return nil
	}
	raw := w.frame.batch.rawSlices[index]
	if len(raw) != sc.Stats.BytesTotal {
		return nil
	}
	tr, original := ragel.TrackRaw, raw
	if decoded {
		tr, original = ragel.TrackDecoded, sc.NormBytes()
	}
	if len(original) != len(view) || &original[0] != &view[0] {
		return nil
	}
	f := &w.postCache.cookieFacts[tr]
	if !decoded && !f.fileKnown && w.frame.batch.slots[index].loc == LocCookie &&
		w.views.fields[index].cookieContext().wordLeaf(len(raw), sc.Stats.RawByteMask, sc.Stats.RawTrim.LastByte) {
		f.fileKnown, f.pathKnown = true, true
	}
	return f
}

func (l *cookieViewFacts) keys(b []byte) assignmentShape {
	return l.projectKeys(b, nil)
}

func (l *cookieViewFacts) projectKeys(b []byte, out *assignmentProjection) assignmentShape {
	if l == nil {
		return inspectCookieAssignments(b, false, nil, nil)
	}
	if l.assignments == 0 {
		l.assignments = inspectCookieAssignments(b, false, nil, out)
	}
	return l.assignments
}

// Promote the same list offsets to the scalar consumer only after
// confirming this is the entire tracked spelling.
func (w *HTTPRegionWorkspace) cookieKeys(index int, sc *ragel.Scratch, view []byte, decoded bool) assignmentShape {
	lane := w.cookieLane(index, sc, view, decoded)
	if lane == nil || lane.assignments != 0 {
		return lane.keys(view)
	}
	return lane.projectKeys(view, w.fieldViews(&w.views.fields[index]).assignments(decoded).structure)
}

func (l *cookieViewFacts) filename(b []byte, m *[4]uint64) bool {
	if l == nil {
		return uploadFilenameMasked(b, false, m).family != ""
	}
	if !l.fileKnown {
		l.fileKnown = true
		l.fileEvidence = uploadFilenameMasked(b, false, m).family != ""
	}
	return l.fileEvidence
}
func (l *cookieViewFacts) resource(b []byte, name string, m *[4]uint64, link *referenceField) bool {
	if l == nil {
		return link.fieldResourcePath(b, name, m).family != ""
	}
	if !l.pathKnown {
		l.pathKnown = true
		l.pathEvidence = link.fieldResourcePath(b, name, m).family != ""
	}
	return l.pathEvidence
}

// Only complete raw or decoded lanes can consume the committed bank.
// A quoted interior, pre-scan value or non-materialized track has no
// authority over its parent's literal facts.
var cookieNameToken = ragel.CompileFoldedLiteral("filename")

func (l *cookieViewFacts) hasNameToken(view []byte, sc *ragel.Scratch, decoded bool) bool {
	if l != nil && sc != nil {
		tr := ragel.TrackRaw
		if decoded {
			tr = ragel.TrackDecoded
		}
		if f := trackLiterals(sc, tr, len(view)); f.known {
			return f.bits&(1<<(factExcerptBase+upExcerptName)) != 0
		}
	}
	return cookieNameToken.Index(view) >= 0
}

func (l *cookieViewFacts) simple(view []byte, m *[4]uint64, sc *ragel.Scratch, decoded bool) bool {
	if len(view) < 5 || len(view) > 1024 || (m[0]&nonCleanCookieKVMask0)|(m[1]&nonCleanCookieKVMask1)|m[2]|m[3] != 0 || m[0]&(1<<'=') == 0 {
		return false
	}
	if m[0]&(1<<'.') != 0 && (maskLetter(m, 'e') && maskLetter(m, 'y') && maskLetter(m, 'j') || l.filename(view, m)) {
		return false
	}
	if maskHas(m, '-') && l.hasNameToken(view, sc, decoded) {
		return false
	}
	return l.keys(view)&assignmentSimple != 0
}

func (w *HTTPRegionWorkspace) simpleCookie(index int, sc *ragel.Scratch, view []byte, m *[4]uint64, decoded bool) bool {
	if m[0]&(1<<'=') == 0 {
		return false
	}
	return w.cookieLane(index, sc, view, decoded).simple(view, m, sc, decoded)
}

// The telemetry grammar has no quoted-pair escapes. Interior quotes
// reject this projection. An accepted interior excludes precisely the
// two surrounding quotes; every other byte from the track mask remains.
func (v *fieldProjections) cookieInterior(b []byte, decoded bool, alphabet *[4]uint64) ([]byte, [4]uint64, *referenceField, labelSyntaxBits) {
	i := 0
	if decoded {
		i = 1
	}
	var r *referenceField
	if v != nil {
		r = &v.inner[i]
	}
	inner := b[1 : len(b)-1]
	shape := v.labelSyntax(inner, decoded, true)
	mask := *alphabet
	mask[0] &^= 1 << '"'
	return inner, mask, r, shape
}
