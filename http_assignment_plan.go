package secvec

import "github.com/yaklang/minirehs/ragel"

// Low bits retain the existing record vocabulary. Upper bits belong to
// the raw component only: the form-space view must not erase a '+'.
const (
	assignmentPrefix = 1 << (8 + iota)
	assignmentPercent
	assignmentPlus
	assignmentNonIdent
	assignmentLine
	assignmentLong
	assignmentNonLabel
	assignmentSpace
)

const (
	assignmentMethod ragel.Class = 1 << iota
	assignmentVerb
	assignmentLength
	assignmentRole
	assignmentAdmin
	assignmentPrimaryRole
)

var fieldAssignments = func() *ragel.AssignmentPlan {
	var s ragel.AssignmentSpec
	add := func(class ragel.Class, keys ...string) {
		for _, key := range keys {
			s.Keys = append(s.Keys, ragel.Word{ID: ragel.WordID(len(s.Keys) + 1), Text: key, Match: ragel.WordExact, Class: class, FoldASCII: true})
		}
	}
	add(assignmentMethod|assignmentVerb, "_method")
	add(assignmentVerb, "http_method", "x-http-method-override")
	add(assignmentLength, "content-length", "content_length")
	add(assignmentRole|assignmentPrimaryRole, "role")
	add(assignmentRole, "roles", "user_role", "access_level")
	add(assignmentAdmin, "admin", "is_admin", "isadmin")
	s.Tags['%'] = assignmentPercent
	s.Tags['+'] = assignmentPlus
	s.Tags[','] = 1 << hppComma
	s.Tags[';'] = 1 << hppSemi
	s.Tags['='] = 1 << hppEq
	s.Tags['\r'], s.Tags['\n'] = 1<<hppBreak|assignmentLine, 1<<hppBreak|assignmentLine
	s.Tags['<'] = 1 << hppBreak
	for i := range s.Tags {
		if c := byte(i); !isIdentByteASCII(c) && c != '-' {
			s.Tags[i] |= assignmentNonIdent
			if c != '.' {
				s.Tags[i] |= assignmentNonLabel
			}
		}
	}
	s.Tags[' '] |= assignmentSpace
	for _, word := range hppPercentPatterns {
		s.Fragments = append(s.Fragments, ragel.LiteralBit{Bit: word.bit, Text: word.lit})
	}
	s.Followed = assignmentPrefix
	for _, prefix := range []string{"%0", "%2", "%3"} {
		s.Fragments = append(s.Fragments, ragel.LiteralBit{Bit: 8, Text: prefix})
	}
	p, err := ragel.CompileAssignments(s)
	if err != nil {
		panic(err)
	}
	return p
}()

var (
	screenAssignmentFields = func() *ragel.FormPlan {
		p, err := screenFormFields.WithAssignments(fieldAssignments).WithAssignmentPadding(trimWSLUT)
		if err != nil {
			panic(err)
		}
		return p
	}()
	standaloneAssignments = formFields.WithAssignments(fieldAssignments)
)

type assignmentField struct {
	hash       uint32
	equal, end uint16
	key, value uint16
	class      uint8
	tokens     uint8
}

// Spans are used only by the bounded proof path. Large records keep
// their aggregate wire facts and follow the existing size policy.
type assignmentRecord struct {
	leading, trailingBytes                  int
	wireTags, wireTokens                    uint16
	fields                                  [32]assignmentField
	n                                       int
	tags                                    uint16
	tokens                                  uint16
	extraEqual, invalid, overflow, trailing bool
}

func (r *assignmentRecord) observe(f *ragel.FormPair, a ragel.Assignment, size int) {
	r.tags |= a.KeyTags | a.ValueTags
	r.tokens |= uint16(a.KeyTokens | a.ValueTokens)
	if f.End < size {
		r.tags |= 1 << hppAmp
		r.trailing = f.End == size-1
	}
	if f.Equal >= 0 {
		r.tags |= 1 << hppEq
	}
	if a.ValueTags&(1<<hppEq) != 0 {
		r.extraEqual = true
	}
	if r.n >= len(r.fields) {
		r.overflow = true
		return
	}
	if f.Equal <= f.Start {
		r.invalid = true
	}
	if f.Equal <= f.Start || f.Equal-f.Start > 48 {
		a.KeyTags |= assignmentLong
	}
	r.fields[r.n] = assignmentField{a.KeyHash, uint16(f.Equal), uint16(f.End), a.KeyTags, a.ValueTags, uint8(a.KeyClass), uint8(a.ValueTokens)}
	r.n++
}

// The HTTP framer keeps the original name, value and spans. The HPP
// proof uses offsets in the canonical assignment projection. Preserve
// untrimmed wire tags for admission even when the final run is discarded.
func (r *assignmentRecord) observeWire(field *ragel.FormPair, cur *ragel.FormCursor, size int) {
	a, edge := cur.Assignment(), cur.AssignmentEdges()
	if edge.Leading != 0 {
		r.leading = edge.Leading
	}
	r.trailingBytes = edge.Trailing
	r.wireTags |= edge.Tags
	r.wireTokens |= uint16(edge.EndTokens)
	if r.leading == 0 && edge.Trailing == 0 {
		r.observe(field, a, size)
		return
	}
	f := *field
	size -= r.leading + edge.Trailing
	f.Start = max(0, f.Start-r.leading)
	f.End -= r.leading + edge.Trailing
	if f.Equal >= 0 {
		f.Equal -= r.leading
	}
	if f.Start == size {
		r.trailing = f.Start > 0
		return
	}
	r.observe(&f, a, size)
}

func (r *assignmentRecord) read(raw []byte) {
	cursor := standaloneAssignments.Read(raw)
	var field ragel.FormPair
	for cursor.Next(&field, nil) {
		r.observe(&field, cursor.Assignment(), len(raw))
	}
}

// This is a conservative exclusion from the structured proof only.
// A folded hash collision always selects the full comparison path.
func (r *assignmentRecord) plain(facts uint64) bool {
	for i := 0; i < r.n; i++ {
		e := &r.fields[i]
		if e.key&assignmentLong != 0 {
			return true
		}
		class := ragel.Class(e.class)
		if e.key&assignmentNonIdent != 0 || class&(assignmentVerb|assignmentLength) != 0 {
			return false
		}
		if e.value&assignmentPercent != 0 && facts&(1<<hppEscAmp|1<<hppDoubleAmp) != 0 {
			return false
		}
		if e.value&(1<<hppComma|assignmentPercent) != 0 && class&assignmentRole != 0 {
			return false
		}
		for j := 0; j < i; j++ {
			if r.fields[j].hash == e.hash {
				return false
			}
		}
	}
	return !r.overflow
}

func (r *assignmentRecord) needsQueryProof(raw []byte, multi bool) bool {
	tags, tokens := r.tags|r.wireTags, r.tokens|r.wireTokens
	long := len(raw) > maxProofBytes
	pct := tags&assignmentPercent != 0
	if !multi && !long && tags&(1<<hppSemi|1<<hppComma|assignmentLine) == 0 &&
		!(pct && (tags&(1<<hppAmp) != 0 || tokens&assignmentPrefix != 0)) {
		return false
	}
	if long || pct || tags&(1<<hppSemi|assignmentLine) != 0 {
		return true
	}
	return !r.plain(0)
}

func (r *assignmentRecord) proof(raw []byte) (scalarProof, bool) {
	raw = raw[r.leading : len(raw)-r.trailingBytes]
	if len(raw) < 5 {
		return scalarProof{}, false
	}
	if r.tokens&(1<<hppOverlong) != 0 {
		return scalarProof{}, true
	}
	if len(raw) > maxProofBytes {
		return scalarProof{}, false
	}
	facts := uint64(r.tokens|r.tags) & scalarListMask
	return (assignmentInput{}).hppListFromRecord(raw, true, facts, true, false, r), false
}
