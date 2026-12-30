//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The two alphabets and length bounds are part of the item grammar.
// A final separator is optional, an empty interior item is not.
const tagPair = `[a-zA-Z][a-zA-Z0-9_.-]{1,31}:[a-zA-Z0-9_][a-zA-Z0-9_./:-]{0,127}`

var tagStart = fieldplan.CompileWireForms(`(?s:.{0,34})(?:%3[aA]|:)`)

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

type admissionGrammar uint8

const (
	admissionLabel admissionGrammar = iota
	admissionRecord
	admissionBrand
)

func compileAdmissionText(kind admissionGrammar, forms *ragel.ASCIIClassifier) *ragel.TextPlan {
	s := ragel.TextSpec{Forms: forms}
	add := func(c ragel.Class, mode ragel.WordMatch, fold bool, values ...string) {
		for _, v := range values {
			s.Words = append(s.Words, ragel.Word{ID: ragel.WordID(len(s.Words) + 1), Text: v, Class: c, Match: mode, FoldASCII: fold})
		}
	}
	for _, t := range fieldplan.PrototypeLiterals() {
		add(textPrototype, ragel.WordContains, true, t.Text)
	}
	switch kind {
	case admissionBrand:
		add(textRepeated, ragel.WordContains, false, "..", "--")
	case admissionRecord:
		add(textRecordKey, ragel.WordContains, true, fieldplan.RecordKeyParts()...)
	default:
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
	cookieRecordText = compileAdmissionText(admissionRecord, nil)
	cookieWordsOnly  = func() *ragel.TextPlan {
		p, err := ragel.CompileTextPlan(ragel.TextSpec{})
		if err != nil {
			panic(err)
		}
		return p
	}()
	displayText = compileAdmissionText(admissionLabel, nil)
	tagText     = compileAdmissionText(admissionLabel, fieldplan.CompileWireForms(tagPair+"(?:,"+tagPair+")+,?"))
)

type admissionText struct {
	view         []byte
	mask         [4]uint64
	classes      ragel.Class
	forms        uint64
	wordRejected bool
}

// Prefix classes and trigrams refer to the same emitted word. A failed
// word must not truncate the transport needed by the later region visitor.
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
		if p == cookieWordsOnly || p == cookieRecordText {
			if err := r.ObserveLexicon(recordWords, &a.words); err != nil {
				panic(err)
			}
		}
	} else {
		r = p.Start(words)
	}
	var status ragel.GrammarStatus
	x.wordRejected, status = r.FeedWordPrefixes(raw, true, identifierLeadForms, acceptIdentifierWord)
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
		(*fieldProjections)(nil).displayField(raw, x.view, encoded, m.keyFacts.has(usePassive), rm, &x.mask, &x)
}

func (w *HTTPRegionWorkspace) cookieRecordField(m *httpFieldMeta, lane int, raw []byte, rm *[4]uint64) bool {
	if len(raw) < 7 || len(raw) > 4096 || maskHas(rm, '\\') || rm[2]|rm[3] != 0 {
		return false
	}
	encoded := maskHas(rm, '%')
	var x admissionText
	var ok bool
	if encoded && m.cookieObject&cookieObjectKnown != 0 {
		// The committed plan recognized both literal sets, but never
		// substitutes for the case-preserving layer or its strict policy.
		// Keep the same layer available even on rejection.
		if m.cookieObject&(cookieObjectSpace|cookieObjectMarker) == cookieObjectSpace {
			x, ok = w.projectAdmission(m, lane, raw, true, cookieWordsOnly)
		} else {
			a := w.reserveLayer(m, lane, len(raw))
			a.layer = containerPlan.ProjectLexical(a.data[:0], raw, nil, recordWords, &a.words)
			w.fieldViews(m).lane[0] = a.layer
			x.view, x.mask, ok, _ = a.layer.Read(printableWirePlan)
			if m.cookieObject&cookieObjectMarker != 0 {
				return false
			}
		}
	} else {
		x, ok = w.projectAdmission(m, lane, raw, encoded, cookieRecordText)
	}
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
	reject, status := r.FeedWordPrefixes(view, true, identifierLeadForms, acceptIdentifierWord)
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

// A colon-separated record requires a declared key at the literal start.
// An ampersand-separated record instead uses the committed decoded alphabet.
// Neither the encoded suffix nor the value can establish the key by itself.
var telemetryDots = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{{Text: ".."}})
var telemetryID = fieldplan.CompileWireForms(`[uU]?[iI][dD](?:=|%3[dD])`)

// Bind only complete wire fields. The permissive spelling remains available
// to the main visitor even if this admission rule rejected the field.
func (w *HTTPRegionWorkspace) admissionPercent(m *httpFieldMeta, lane int, raw []byte) *ragel.PercentProjection {
	if m.pendingLayer != 0 {
		if a := w.layers[m.pendingLayer-1]; a != nil && a.owner == m {
			return &a.layer
		}
	}
	a := w.reserveLayer(m, lane, len(raw))
	a.layer = containerPlan.ProjectFieldLexical(a.data[:0], raw, nil, recordWords, &a.words)
	w.fieldViews(m).lane[0] = a.layer
	return &a.layer
}

func (w *HTTPRegionWorkspace) telemetryField(meta *httpFieldMeta, lane int, raw []byte, rm *[4]uint64, name string) bool {
	n := len(raw)
	if n < 12 || n > 4096 || (rm[2]|rm[3]) != 0 || rm[0]&(1<<';'|1<<'<'|1<<'>'|1<<'\''|1<<'$') != 0 || maskHas(rm, '\\') {
		return false
	}
	pct := maskHas(rm, '%')
	if !maskHas(rm, '=') && !(pct && maskHas(rm, '3') && maskLetter(rm, 'd')) {
		return false
	}
	maybeList := maskHas(rm, '&') || pct && maskHas(rm, '2') && maskHas(rm, '6')
	maybeID := n <= 256 && !maskHas(rm, ' ') && (raw[0]|32 == 'i' || raw[0]|32 == 'u')
	if !maybeList && !maybeID {
		return false
	}
	view, vm := raw, *rm
	if pct || maskHas(rm, '+') || meta.cookieProjection == 0 {
		layer := w.admissionPercent(meta, lane, raw)
		var ok bool
		view, vm, ok, _ = layer.ReadInto(printableCookiePlan, w.preSkipDecBuf[:])
		if !ok {
			return false
		}
	} else {
		exact := w.views.cookieMask[meta.cookieProjection-1]
		vm[0], vm[1] = exact[0], exact[1]
		if vm[0]&printableWireReject[0]|vm[1]&printableWireReject[1] != 0 {
			return false
		}
	}
	if !maskHas(&vm, '=') {
		return false
	}
	if maskHas(&vm, '&') {
		return len(view) >= 8 && (*fieldProjections)(nil).isStrictCleanTelemetryCookie(meta, nil, raw, view, len(view) != n || maskHas(rm, '+'), name, rm, &vm, nil, nil, w.engine)
	}
	if !maybeID || !maskHas(&vm, ':') {
		return false
	}
	// This alphabet excludes both plus and space. Its membership is
	// invariant under the telemetry list's plus normalization.
	const digits = (uint64(0x3ff) << '0') | 1<<'-' | 1<<'.' | 1<<':' | 1<<'='
	const letters = uint64(0x3ffffff)<<('A'-64) | uint64(0x3ffffff)<<('a'-64) | 1<<('_'-64)
	if vm[0]&^digits|vm[1]&^letters != 0 {
		return false
	}
	bits, _ := telemetryID.LongestPrefix(raw)
	return bits != 0 && !telemetryDots.ContainsAny(view) && !hasTailExecExt(view) && !hasPrototypeBytesFoldMasked(view, &vm) && meta.passesEncodedGuard(LocCookie, raw, view, rm, &vm)
}

// A brand is 2..48 bytes and a version is 1..32 bytes. Internal dots
// are permitted. Consecutive dots or dashes and reserved names veto
// the form on the same spelling, including across chunk boundaries.
const clientBrand = `[a-zA-Z0-9][a-zA-Z0-9_.: -]{0,46}[a-zA-Z0-9_.:-];[0-9](?:[0-9.]{0,30}[0-9])?`

var clientBrandList = compileAdmissionText(admissionBrand, fieldplan.CompileWireForms(clientBrand+`(?:\|`+clientBrand+`)*`))

func isStrictCleanClientHintBrandList(view []byte, mask *[4]uint64) bool {
	if len(view) < 6 || len(view) > 512 || !maskHas(mask, ';') {
		return false
	}
	r := clientBrandList.Start(nil)
	return r.Feed(view, true, nil) == 0 && r.Forms != 0 && r.Classes&(textPrototype|textRepeated) == 0
}
