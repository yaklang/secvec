package vecplan

import "github.com/yaklang/minirehs/ragel"

const (
	typeWithClass = 1 << (2 + iota)
	typeQualified
	typeDescriptor
	typeAssembly
	typeTag
	typeAttribute
)

// Record facts belong to an individual spelling. The key and its value
// cannot use two separately transformed field views.
func textRecord(f ragel.LanguageFacts, direct bool) RecordKind {
	has := func(id int) bool { return f.Terms[0]&(1<<id) != 0 }
	if direct {
		if f.Counted.Unclassified || f.Counted.Signed || f.Counted.Triggered&(1<<conCustom) != 0 {
			return CountedRecord
		}
		if has(conFramework) && f.After&typeAssembly != 0 {
			return CLRRecord
		}
		if f.After&(typeWithClass|typeDescriptor) != 0 || f.After&typeQualified != 0 && has(conEndpointNames) {
			return JavaRecord
		}
	}
	if f.After&typeTag != 0 || f.Has('<') && (f.Forms&formElement != 0 && (f.Scoped[0]&(1<<conTypeNames) != 0 || has(conEndpointNames)) ||
		f.After&typeAttribute != 0 || has(conXStream) && has(conTypeNames) ||
		has(conJavaRoot) && has(conJavaBinding) && has(conJavaAction)) {
		return JavaRecord
	}
	if f.Forms&formTuple != 0 && (has(conTypeNames) || has(conEndpointNames)) {
		return JavaRecord
	}
	if direct && (f.Forms&formPrototype != 0 && f.Has(':') || f.Forms&(formCtor|formProperty) == formCtor|formProperty || has(conFactory) && (f.Has('"') || f.Has('{') || f.Has(':') || f.Has('<'))) {
		return JavaRecord
	}
	return NoRecord
}

func (c ContainerFacts) TextRecord(a ragel.FlowActions, tr ragel.TrackKind, direct bool) (RecordKind, bool) {
	src, known := a.Language(tr, spellingSource)
	if !known {
		return NoRecord, false
	}
	if k := textRecord(src, direct); k != NoRecord {
		return k, true
	}
	if !src.Has('\\') {
		return NoRecord, true
	}
	f, ok := a.Language(tr, spellingSingle)
	if !ok {
		return NoRecord, false
	}
	// A delimiter that is itself escaped consumes the pair. In particular
	// an escaped backslash followed by a letter never activates the
	// second view on its own, even though the letter appears in the AC.
	active := f.Escaped('n') && src.Has('.') || f.Escaped('x') || f.Escaped('X') || f.Escaped('u') || f.Escaped('U') || f.Escaped('"')
	view := spellingSingle
	if f.Bytes < src.Bytes && f.Bytes <= 1024 && f.Has('\\') {
		z, ok := a.Language(tr, spellingDouble)
		if !ok {
			return NoRecord, false
		}
		if z.Bytes < f.Bytes {
			view = spellingDouble
			f = z
			active = active || src.Forms&formDoubleBinary != 0
		}
	}
	if k := textRecord(f, true); k != NoRecord {
		return k, true
	}
	if f.Terms[0]&(1<<conLatinHeader) != 0 {
		return JavaRecord, true
	}
	if active && binarySpelling(f) {
		if k, ok := classifyDirect(a, tr, view); !ok || k != NoRecord {
			return k, ok
		}
	}
	// Whole records already have an operand boundary at byte zero. An
	// embedded pair must first prove a legal following instruction.
	embedded := f.Ordered&1 != 0
	// An explicit stop is irrevocable. Only the unterminated form
	// requires the remainder of the field to be structurally sound.
	framed := f.Bytes >= 8 && f.Head&headLines != 0 && (f.Forms&formStoppedCall != 0 || f.FinalForms&formFramedCall != 0)
	if active && (embedded || framed) && f.Terms[0]&(1<<conAllowedPair) == 0 && f.Has('.') {
		return PythonRecord, true
	}
	if f.Has('<') && f.Terms[0]&(1<<conComment) != 0 {
		q, ok := a.Language(tr, spellingSingleXML)
		if !ok {
			return NoRecord, false
		}
		if k := textRecord(q, true); k != NoRecord {
			return k, true
		}
	}
	return NoRecord, true
}
func (c ContainerFacts) ExpressionRecord(a ragel.FlowActions, tr ragel.TrackKind) (bool, bool) {
	i := spellingSingle
	if c.has(conEncodedOpener) && !c.has(conOpenExpression) {
		i = spellingJoinedForm
	}
	dst, ok := a.Language(tr, i)
	if !ok {
		return false, false
	}
	return dst.Terms[0]&(1<<conExpressionTerm) != 0, true
}
