//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Admit a small, unambiguous subset of named GraphQL selections.
// This is an observation, not schema, permission or query validation.
// It never replaces any reducer used by security detection.
func (w *HTTPRegionWorkspace) namedSelection(i int) bool {
	f, m := w.frame.batch.slots[i], &w.views.fields[i]
	if m.argument != 0 || m.dotQuote || m.broken || m.truncated || m.conflict || m.identifier || m.literal || m.filename ||
		m.component != httpValueOnly || !selectionPrefix(f.value, m) || businessKey(w.context.profile.businessName(f)) != 14 ||
		!(f.loc == LocQuery || f.loc == LocBody && (m.container == httpJSON || m.container == httpForm)) {
		return false
	}
	return true
}

// Up to three declarations and eight uses fit in the scanner's twelve
// token registers. Each reference is an exact half-open span. No name
// hash, token count or spelling outside this field can prove equality.
const (
	selectionState = iota
	selectionOperation
	selectionDepth
	selectionCount
	selectionUses
	selectionDeclarations
	selectionReferences = selectionDeclarations + 3
	maxSelectionVars    = selectionReferences - selectionDeclarations
	maxSelectionUses    = (len(ragel.TokenRegisters{}) - selectionReferences) * 2
)

const (
	selectKeyword = iota
	selectOperation
	selectAfterName
	selectDeclaration
	selectVariable
	selectColon
	selectScalar
	selectNullable
	selectEndType
	selectOpen
	selectField
	selectAfterField
	selectArgument
	selectArgumentColon
	selectDollar
	selectReference
	selectAfterReference
	selectAfterArguments
	selectAfterChild
	selectDone
	selectInvalid
)

func reduceNamedSelection(r *ragel.TokenRegisters, t ragel.SyntaxToken) {
	state := r[selectionState]
	if state == selectInvalid {
		return
	}
	c, _ := t.Symbol()
	// Ragel emits line breaks as tokens. Here they have the same role
	// as spaces between tokens, including in a multiline selection.
	if c == '\r' || c == '\n' {
		return
	}
	r[selectionState] = selectInvalid
	name := t.ASCIIName() && t.End()-t.Start() <= 64 && t.End() <= fieldplan.MaxArgumentBytes
	span := uint64(t.Start())<<16 | uint64(t.End())
	switch state {
	case selectKeyword:
		// selectionPrefix has already proved the exact leading bytes.
		// The tokenizer's folded keywords are limited to ten letters.
		if t.Start() == 0 && (t.EqualFold("query") || t.EqualFold("mutation") || name && t.End() == 12) {
			r[selectionState] = selectOperation
		}
	case selectOperation:
		if name {
			r[selectionOperation], r[selectionState] = span, selectAfterName
		}
	case selectDeclaration:
		if c == '$' && r[selectionCount] < maxSelectionVars {
			r[selectionState] = selectVariable
		}
	case selectVariable:
		if name {
			r[selectionDeclarations+r[selectionCount]] = span
			r[selectionState] = selectColon
		}
	case selectColon:
		if c == ':' {
			r[selectionState] = selectScalar
		}
	case selectScalar:
		if name {
			r[selectionDeclarations+r[selectionCount]] |= span << 32
			r[selectionCount]++
			r[selectionState] = selectNullable
		}
	case selectNullable, selectEndType:
		switch {
		case c == '!' && state == selectNullable:
			r[selectionState] = selectEndType
		case c == ',':
			r[selectionState] = selectDeclaration
		case c == ')':
			r[selectionState] = selectOpen
		}
	case selectAfterName, selectOpen, selectField, selectAfterField, selectAfterArguments, selectAfterChild:
		switch {
		case c == '(' && state == selectAfterName:
			r[selectionState] = selectDeclaration
		case c == '(' && state == selectAfterField && r[selectionCount] > 0:
			r[selectionState] = selectArgument
		case c == '{' && (state == selectAfterName || state == selectOpen || state == selectAfterField || state == selectAfterArguments):
			if r[selectionDepth] < 16 {
				r[selectionDepth]++
				r[selectionState] = selectField
			}
		case name && r[selectionDepth] > 0:
			r[selectionState] = selectAfterField
		case c == '}' && r[selectionDepth] > 0 && state != selectField:
			r[selectionDepth]--
			r[selectionState] = selectAfterChild
			if r[selectionDepth] == 0 {
				r[selectionState] = selectDone
			}
		}
	case selectArgument:
		if name {
			r[selectionState] = selectArgumentColon
		}
	case selectArgumentColon:
		if c == ':' {
			r[selectionState] = selectDollar
		}
	case selectDollar:
		if c == '$' {
			r[selectionState] = selectReference
		}
	case selectReference:
		if n := r[selectionUses]; name && n < uint64(maxSelectionUses) {
			r[selectionReferences+n/2] |= span << (32 * (n % 2))
			r[selectionUses]++
			r[selectionState] = selectAfterReference
		}
	case selectAfterReference:
		if c == ')' {
			r[selectionState] = selectAfterArguments
		} else if c == ',' {
			r[selectionState] = selectArgument
		}
	}
}

// Reject edited identifiers. Escapes in surrounding whitespace do not
// change the spelling of an argument, type, variable or operation.
func selectionRange(fs *ragel.FieldSyntax, span uint32, length int) (uint32, uint32, bool) {
	from, to := span>>16, span&65535
	a, z, ok := fs.RawRange(from, to)
	return a, z, ok && z > a && z-a == to-from && int(z) <= length
}

// Only scalar shapes are checked. Schema, permissions, custom scalars,
// default values and input objects remain outside this observation.
func selectionScalar(kind string, scalar byte, value string) bool {
	number := scalar == '-' || jsonDigit(scalar)
	switch kind {
	case "ID":
		return scalar == 0 || number
	case "String":
		return scalar == 0
	case "Boolean":
		return scalar == 't' || scalar == 'f'
	case "Float":
		return number || scalar == '.'
	case "Int":
		if !number {
			return false
		}
		limit := "2147483647"
		if scalar == '-' {
			value, limit = value[1:], "2147483648"
		}
		return len(value) < len(limit) || len(value) == len(limit) && value <= limit
	}
	return false
}

// Require a bijection between declarations and direct JSON members.
// All references must resolve, and every declaration must be used.
// Order may differ in the declaration, use sites and variables object.
func (b *httpBusinessCapture) boundVariablesFacts(w *HTTPRegionWorkspace, i int, f *httpParamRef, m *httpFieldMeta, obs ragel.ReductionFacts, r *ragel.TokenRegisters) bool {
	n := int(r[selectionCount])
	if n == 0 {
		return r[selectionUses] == 0
	}
	if m.container != httpJSON || m.scope == 0 || b.variables.limited || int(r[selectionUses]) < n {
		return false
	}
	var set *httpVariableSet
	for j := 0; j < b.variables.n; j++ {
		x := &b.variables.sets[j]
		if x.document == m.document && x.owner == m.scope {
			if set != nil {
				return false
			}
			set = x
		}
	}
	if set == nil || int(set.members) != n || set.object == 0 || set.first > len(w.views.fields)-n {
		return false
	}
	word := func(span uint32) string {
		from, to := span>>16, span&65535
		a, z, ok := obs.RawRange(from, to)
		if !ok || z <= a || z-a != to-from || int(z) > len(f.value) {
			return ""
		}
		return f.value[a:z]
	}
	var matched, used uint8
	var names [maxSelectionVars]string
	for j := 0; j < n; j++ {
		d := r[selectionDeclarations+j]
		name := word(uint32(d))
		kind := word(uint32(d >> 32))
		if name == "" || kind == "" {
			return false
		}
		names[j] = name
		for k := 0; k < n; k++ {
			a := set.first + k
			field, x := w.frame.batch.slots[a], &w.views.fields[a]
			if x.document != m.document || x.container != httpJSON || x.scope != set.object || x.component != httpValueOnly || x.broken || x.truncated || x.conflict || x.identifier {
				return false
			}
			if field.name == name {
				if matched&(1<<k) != 0 || !selectionScalar(kind, x.businessScalar, field.value) {
					return false
				}
				matched |= 1 << k
				break
			}
		}
	}
	if int(matched) != (1<<n)-1 {
		return false
	}
	for j := uint64(0); j < r[selectionUses]; j++ {
		name := word(uint32(r[selectionReferences+j/2] >> (32 * (j % 2))))
		var bit uint8
		for k, v := range names[:n] {
			if name == v {
				bit = 1 << k
				break
			}
		}
		if bit == 0 {
			return false
		}
		used |= bit
	}
	return used == matched
}

func (b *httpBusinessCapture) operationOutput(s *businessScope, w *HTTPRegionWorkspace, i, k int, st *ragel.StreamStats, acts ragel.ActionFacts) {
	if b.conflict {
		return
	}
	f, m := w.frame.batch.slots[i], &w.views.fields[i]
	start, end := 0, len(f.value)
	if k == 14 {
		if st == nil || st.BytesTotal != end || !w.namedSelection(i) {
			return
		}
		enc := argumentEncoding(f.loc, m)
		var obs ragel.ReductionFacts
		if enc == ragel.FieldIdentity {
			obs = acts.Reduction(ragel.TrackRaw)
		} else {
			obs = acts.FieldReduction()
			cov := obs.Coverage()
			if !cov.Mapped || cov.Encoding != enc || cov.Limited || cov.Runs > ragel.MaxSyntaxEdits ||
				cov.ErrorAt != -1 || cov.From != 0 || int(cov.To) != end {
				return
			}
		}
		var summary ragel.SyntaxSummary
		var r ragel.TokenRegisters
		if obs.Summary.Read(&summary) == nil || obs.Registers.Read(&r) == nil {
			return
		}
		if st.HasFences || summary.Status.Incomplete() || uint64(summary.Processed) != summary.Bytes ||
			r[selectionState] != selectDone || !b.boundVariablesFacts(w, i, &f, m, obs, &r) {
			return
		}
		span := uint32(r[selectionOperation])
		from, to := span>>16, span&65535
		a, z, ok := obs.RawRange(from, to)
		if !ok || z <= a || z-a != to-from || int(z) > end {
			return
		}
		start, end = int(a), int(z)
	} else if end > 64 {
		return
	}
	if s.operation == 0 {
		s.operation, s.from, s.to = i+1, uint16(start), uint16(end)
		return
	}
	other := w.frame.batch.slots[s.operation-1].value
	if other[s.from:s.to] == f.value[start:end] {
		b.signals |= HTTPBusinessNamedOperation
	} else {
		b.conflict = true
	}
}
