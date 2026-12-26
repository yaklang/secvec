//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// The two alphabets and length bounds are part of the item grammar.
// A final separator is optional, an empty interior item is not.
const tagPair = `[a-zA-Z][a-zA-Z0-9_.-]{1,31}:[a-zA-Z0-9_][a-zA-Z0-9_./:-]{0,127}`

var tagStart = compileWireForms(`(?s:.{0,34})(?:%3[aA]|:)`)

const (
	textPrototype ragel.Class = 1 << iota
	textRecordKey
	textRepeated
	textKeyPart
	textScheme
	textCommand
	textEnvelope
	textBinary
	textTagForm
	textWordRejected
	textClassified
)

func compileAdmissionText(record bool, forms *ragel.ASCIIClassifier) *ragel.TextPlan {
	s := ragel.TextSpec{Forms: forms}
	add := func(c ragel.Class, mode ragel.WordMatch, fold bool, values ...string) {
		for _, v := range values {
			s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: v, Class: c, Match: mode, FoldASCII: fold})
		}
	}
	for _, t := range prototypeLiterals {
		add(textPrototype, ragel.WordContains, true, t.Text)
	}
	if record {
		add(textRecordKey, ragel.WordContains, true, "alg", "jku", "x5u", "kid", "oast")
	} else {
		add(textRepeated, ragel.WordContains, false, "..", "//", "--")
		add(textKeyPart, ragel.WordContains, true, "eyj")
		add(textCommand, ragel.WordPrefix, true, "mv ", "cp ", "dd ")
		add(textScheme, ragel.WordPrefix, true, "http/", "data:", "phar:", "file:", "gopher:", "dict:", "ldap:", "javascript:", "vbscript:")
		add(textEnvelope, ragel.WordPrefix, true, "eyj", "ro0a", "gasv", "aced", "ac ed", "ac-ed", "ac:ed")
		add(textBinary, ragel.WordPrefix, false, "PD", "PH", "PC", "PG", "PK", "BAh", "UEs", "TVq", "Tzo", "f0V", "YTo", "Czo", "_wE")
	}
	p, err := ragel.CompileTextPlan(s)
	if err != nil {
		panic(err)
	}
	return p
}

var (
	cookieRecordText = compileAdmissionText(true, nil)
	displayText      = compileAdmissionText(false, nil)
	tagText          = compileAdmissionText(false, compileWireForms(tagPair+"(?:,"+tagPair+")+,?"))
)

type admissionText struct {
	view         []byte
	mask         [4]uint64
	classes      ragel.Class
	forms        uint64
	wordRejected bool
}

// The word observer only reads the completed span. A failed item or word
// must not truncate the transport layer needed by the later region visitor.
func (w *HTTPRegionWorkspace) projectAdmission(m *httpFieldMeta, lane int, raw []byte, encoded bool, p *ragel.TextPlan) (admissionText, bool) {
	var words *ragel.WordPlan
	if w.engine != nil {
		words = w.engine.identifierWords
	}
	var r ragel.TextReader
	var a *admissionLayer
	x := admissionText{view: raw}
	if encoded {
		a = w.reserveLayer(m, lane, len(raw))
		x.view = a.data[:]
		r = p.StartPercent(words, containerPlan, x.view, nil)
	} else {
		r = p.Start(words)
	}
	status := r.Feed(raw, true, func(part ragel.WordSpan) {
		if !x.wordRejected && !cleanIdentifierSpan(x.view, part) {
			x.wordRejected = true
		}
	})
	x.classes, x.forms, x.mask = r.Classes, r.Forms, r.Mask
	if encoded {
		a.layer = r.Projection()
		w.fieldViews(m).lane[0] = a.layer
		var ok bool
		x.view, x.mask, ok, _ = a.layer.Read(printableWirePlan)
		if !ok {
			return admissionText{}, false
		}
	}
	return x, status == 0
}

// Only an unchanged, complete raw view can reuse the admission grammar.
// No ownership, name, role or verdict is inferred from these lexical bits.
func (w *HTTPRegionWorkspace) scannedTags(m *httpFieldMeta, view []byte, mask *[4]uint64, f httpParamRef, norm bool) bool {
	if norm {
		m = nil
	}
	if maskHas(mask, '%') {
		return false
	}
	return w.tagField(m, 0, view, mask, f)
}

func (w *HTTPRegionWorkspace) tagField(m *httpFieldMeta, lane int, raw []byte, rm *[4]uint64, f httpParamRef) bool {
	if len(raw) < 12 || len(raw) > 512 || rm[2]|rm[3] != 0 || maskHas(rm, '\\') || maskHas(rm, '+') {
		return false
	}
	encoded := maskHas(rm, '%')
	var x admissionText
	if m != nil && !encoded && m.rawTags != 0 {
		flags := ragel.Class(m.rawTags)
		x = admissionText{view: raw, classes: flags, forms: uint64(flags & textTagForm), wordRejected: flags&textWordRejected != 0}
	} else {
		var ok bool
		x, ok = w.projectAdmission(m, lane, raw, encoded, tagText)
		if !ok {
			return false
		}
		if m != nil && !encoded {
			flags := x.classes | textClassified
			if x.forms != 0 {
				flags |= textTagForm
			}
			if x.wordRejected {
				flags |= textWordRejected
			}
			m.rawTags = uint16(flags)
		}
	}
	if x.forms == 0 || x.classes&textPrototype != 0 || x.wordRejected {
		return false
	}
	if !encoded {
		x.mask = *rm
	}
	var v *fieldProjections
	if m != nil {
		v = w.fieldViews(m)
	}
	return v.fieldEncodedGuard(f.loc, raw, x.view, rm, &x.mask) &&
		(*fieldProjections)(nil).displayField(raw, x.view, encoded, f.name, rm, &x.mask, &x)
}

func (w *HTTPRegionWorkspace) cookieRecordField(m *httpFieldMeta, lane int, raw []byte, rm *[4]uint64) bool {
	if len(raw) < 7 || len(raw) > 4096 || maskHas(rm, '\\') || rm[2]|rm[3] != 0 {
		return false
	}
	encoded := maskHas(rm, '%')
	x, ok := w.projectAdmission(m, lane, raw, encoded, cookieRecordText)
	if !ok || len(x.view) < 2 || x.classes&(textPrototype|textRecordKey) != 0 || x.wordRejected && maskHas(&x.mask, ' ') {
		return false
	}
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '"') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/') | (1 << '+') | (1 << '=') | (1 << '?') | (1 << '&')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('|' - 64)) | (1 << ('~' - 64))
	// Keep the independent prototype check on both wire spellings.
	if len(x.view) >= 5 && (maskHas(&x.mask, '[') || maskHas(&x.mask, ']')) {
		return false
	}
	if x.mask[0]&^allowed0|x.mask[1]&^allowed1|x.mask[2]|x.mask[3] != 0 {
		return false
	}
	if !encoded {
		return m.recordForm(raw, false, true, recordObjectList)
	}
	return fieldRecordShape(x.view, true, true)&recordObjectList != 0
}

func tagPrefix(raw []byte) bool {
	bits, _ := tagStart.LongestPrefix(raw)
	return bits != 0
}

// The record is field-local. Only a complete strict Base64 label can
// contribute. The cookie, argument and admission consumers deliberately
// have different key, alphabet and transfer requirements.
const (
	labelChecked byte = 1 << iota
	labelCookie
	labelArgument
	labelAdmission
	labelHeader
)

var recordLabel = ragel.Base64Label{TrimPadding: true}

func (m *httpFieldMeta) labelRoles(raw []byte, eng *payloadRulesEngine) byte {
	if m.labelRecord != 0 {
		return m.labelRecord
	}
	m.labelRecord = labelChecked
	if len(raw) < 12 || len(raw) > 1536 {
		return labelChecked
	}
	var dst [1152]byte
	facts, n := recordLabel.DecodeFormLabel(raw, dst[:])
	if facts.Status != 0 {
		return labelChecked
	}
	view := dst[:facts.Written]
	roles := fieldRecordRoles(view, true)
	if roles&recordObject != 0 {
		m.labelRecord |= labelArgument
	}
	if roles&(recordObject<<4) == 0 || maskHas(&facts.Mask, '[') || maskHas(&facts.Mask, ']') {
		return m.labelRecord
	}
	var words *ragel.WordPlan
	if eng != nil && maskHas(&facts.Mask, ' ') {
		words = eng.identifierWords
	}
	r := cookieRecordText.Start(words)
	reject := false
	status := r.Feed(view, true, func(part ragel.WordSpan) {
		if !reject && !cleanIdentifierSpan(view, part) {
			reject = true
		}
	})
	if status != 0 || r.Classes&textPrototype != 0 {
		return m.labelRecord
	}
	m.labelRecord |= labelCookie
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '"') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/') | (1 << '+') | (1 << '=') | (1 << '?') | (1 << '&')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64))
	mask := &facts.Mask
	if n >= 12 && r.Classes&textRecordKey == 0 && mask[0]&^allowed0|mask[1]&^allowed1|mask[2]|mask[3] == 0 {
		m.labelRecord |= labelHeader
		if !reject {
			m.labelRecord |= labelAdmission
		}
	}
	return m.labelRecord
}
