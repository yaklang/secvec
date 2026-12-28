//go:build minirehs_regions

package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
)

const (
	vocabEmbed uint16 = 1 + iota
	vocabObject
	vocabImg
	vocabAllowScriptAccess
	vocabAlways
	vocabType
	vocabScriptlet
	vocabData
	vocabSrc
	vocabCode
	vocabMozBinding
	vocabBehavior
	vocabHTC
	vocabJavaScript
	vocabLiveScript
	vocabMocha
	vocabDocument
	vocabWindow
)

var argumentSyntaxVocab = func() *ragel.SyntaxVocabulary {
	v, err := ragel.CompileSyntaxVocabulary(
		ragel.SyntaxVocabularyEntry{Text: "embed", ID: vocabEmbed},
		ragel.SyntaxVocabularyEntry{Text: "object", ID: vocabObject},
		ragel.SyntaxVocabularyEntry{Text: "img", ID: vocabImg},
		ragel.SyntaxVocabularyEntry{Text: "allowscriptaccess", ID: vocabAllowScriptAccess},
		ragel.SyntaxVocabularyEntry{Text: "always", ID: vocabAlways},
		ragel.SyntaxVocabularyEntry{Text: "type", ID: vocabType},
		ragel.SyntaxVocabularyEntry{Text: "text/x-scriptlet", ID: vocabScriptlet},
		ragel.SyntaxVocabularyEntry{Text: "data", ID: vocabData},
		ragel.SyntaxVocabularyEntry{Text: "src", ID: vocabSrc},
		ragel.SyntaxVocabularyEntry{Text: "code", ID: vocabCode},
		ragel.SyntaxVocabularyEntry{Text: "-moz-binding", ID: vocabMozBinding},
		ragel.SyntaxVocabularyEntry{Text: "behavior", ID: vocabBehavior},
		ragel.SyntaxVocabularyEntry{Text: ".htc", ID: vocabHTC},
		ragel.SyntaxVocabularyEntry{Text: "javascript", ID: vocabJavaScript},
		ragel.SyntaxVocabularyEntry{Text: "livescript", ID: vocabLiveScript},
		ragel.SyntaxVocabularyEntry{Text: "mocha", ID: vocabMocha},
		ragel.SyntaxVocabularyEntry{Text: "document", ID: vocabDocument, ExactCase: true},
		ragel.SyntaxVocabularyEntry{Text: "window", ID: vocabWindow, ExactCase: true},
	)
	if err != nil {
		panic(err)
	}
	return v
}()

// Only plan additional attribute spans for a direct plugin argument.
// The prefix is not evidence. The parser must bind the actual element.
func pluginArgument(raw string) bool {
	if len(raw) < 32 {
		return false
	}
	return httpHasPrefixFold([]byte(raw[:6]), "<embed") || httpHasPrefixFold([]byte(raw[:8]), "%3cembed") ||
		httpHasPrefixFold([]byte(raw[:7]), "<object") || httpHasPrefixFold([]byte(raw[:9]), "%3cobject")
}

func imgMediaArgument(raw string) bool {
	if len(raw) < 12 {
		return false
	}
	return httpHasPrefixFold([]byte(raw[:4]), "<img") || httpHasPrefixFold([]byte(raw[:6]), "%3cimg")
}

// A resource by itself can be an ordinary document. Require an explicit
// unrestricted script permission on the same completed element. The
// permission and its source must have unique, unambiguous owners.
func (views *fieldProjections) embeddedAccess(sc *ragel.Scratch, s *ragel.SyntaxSummary, resources *ragel.ResourceRelationSet, field *ragel.FieldSyntax, raw string) bool {
	if s.Status.Incomplete() || s.Markup.Elements != 1 || s.Markup.Attributes < 2 || s.Markup.Attributes > ragel.MaxHTMLAttributes {
		return false
	}
	attrs := sc.HTMLAttributes(ragel.TrackRaw)
	if field != nil {
		attrs = sc.FieldHTMLAttributes()
	}
	return views.embeddedAccessAttrs(attrs, s, resources, field, raw)
}

func (views *fieldProjections) embeddedAccessAttrs(attrs *ragel.HTMLAttributeSet, s *ragel.SyntaxSummary, resources *ragel.ResourceRelationSet, field *ragel.FieldSyntax, raw string) bool {
	if !pluginArgument(raw) || resources == nil || s.Status.Incomplete() || s.Markup.Elements != 1 ||
		s.Markup.Attributes < 2 || s.Markup.Attributes > ragel.MaxHTMLAttributes {
		return false
	}
	if attrs == nil || attrs.Seen != attrs.Count || attrs.Count != s.Markup.Attributes || attrs.Count > ragel.MaxHTMLAttributes {
		return false
	}
	// Legacy plugin dialects can put the source in a generic
	// attribute, or supply an explicit end tag for a void element.
	// Only accept a single owned source with its exact permission.
	if attrs.Count == 2 && views.legacyPlugin(raw, s, field, attrs, resources) {
		return true
	}
	if resources.Seen != 1 || resources.Count != 1 || s.Markup.Status != ragel.SyntaxComplete ||
		s.Markup.Recoveries != 0 || !(httpHasPrefixFold([]byte(raw), "<embed") || httpHasPrefixFold([]byte(raw), "%3cembed")) {
		return false
	}
	r := &resources.Spans[0]
	if r.Use != ragel.ResourceEmbed || r.Kind != ragel.ResourceHTTP || !r.Authority || r.Recovered || r.Ambiguous ||
		r.SchemeTo == 0 || r.SchemeTo >= r.To || r.To-r.SchemeTo <= 2 ||
		r.TagFrom != 0 || r.TagTo != s.Processed || !httpEqualFold([]byte(sourceWord(raw, field, r.NameFrom, r.NameTo)), "src") {
		return false
	}
	// The resource parser records the two slashes even if the host is empty.
	host := sourceWord(raw, field, r.SchemeTo+2, r.SchemeTo+3)
	if len(host) != 1 || !(host[0] >= '0' && host[0] <= '9' || asciiLowerLUT[host[0]] >= 'a' && asciiLowerLUT[host[0]] <= 'z' || host[0] == '[') {
		return false
	}
	granted := false
	for i := range attrs.Spans[:attrs.Count] {
		p := &attrs.Spans[i]
		if p.Recovered || p.TagFrom != r.TagFrom || p.TagTo != r.TagTo {
			return false
		}
		const permit = "allowscriptaccess"
		if p.NameTo-p.NameFrom != uint32(len(permit)) {
			continue
		}
		// A hash is insufficient for a long attribute name. Check the
		// entire delimited identifier before accepting its value.
		name := sourceSpan(raw, field, p.NameFrom, p.NameTo, uint32(len(permit)))
		if name == "" {
			return false
		}
		if !httpEqualFold([]byte(name), permit) {
			continue
		}
		if granted || !httpEqualFold([]byte(sourceWord(raw, field, p.From, p.To)), "always") {
			return false
		}
		granted = true
	}
	return granted
}

// Only compare an already-delimited short token with a contiguous,
// unchanged source spelling. An edit elsewhere in the field is fine.
func sourceWord(raw string, f *ragel.FieldSyntax, start, end uint32) string {
	return sourceSpan(raw, f, start, end, 16)
}

func sourceSpan(raw string, f *ragel.FieldSyntax, start, end, limit uint32) string {
	if start >= end || end-start > limit {
		return ""
	}
	n := end - start
	if f != nil {
		var ok bool
		start, end, ok = f.RawRange(start, end)
		if !ok || end-start != n {
			return ""
		}
	}
	if uint64(end) > uint64(len(raw)) {
		return ""
	}
	return raw[start:end]
}

// An external binding belongs to a particular CSS declaration. A URL
// in a neighboring background, a string or a comment cannot supply it.
func externalStyleBinding(s *ragel.SyntaxSummary, resources *ragel.ResourceRelationSet, f *ragel.FieldSyntax, raw string) bool {
	if resources == nil || s.Status.Incomplete() || s.Markup.Recoveries != 0 || s.CSS.Status != ragel.SyntaxComplete ||
		s.CSS.Recoveries != 0 || s.CSS.Escapes != 0 || s.CSS.Declarations == 0 || resources.Count > ragel.MaxResourceSpans {
		return false
	}
	for _, r := range resources.Spans[:resources.Count] {
		if r.Use != ragel.ResourceCSSURL || (r.Site != ragel.ResourceStyleBody && r.Site != ragel.ResourceInlineCSS) ||
			r.Kind != ragel.ResourceHTTP || !r.Authority || r.Ambiguous || r.Recovered || r.PropertyTo > r.NameFrom || r.CallTo <= r.To || r.CallTo > s.Processed {
			continue
		}
		name := sourceWord(raw, f, r.PropertyFrom, r.PropertyTo)
		if httpEqualFold([]byte(name), "-moz-binding") || httpEqualFold([]byte(name), "behavior") && r.To >= 4 && httpEqualFold([]byte(sourceWord(raw, f, r.To-4, r.To)), ".htc") {
			return true
		}
	}
	return false
}

// On this dedicated track there is no direct invocation. Retain two
// short identifier intervals in the otherwise unused call registers, and
// verify exact token equality inside the single-pass lexical reducer.
func reduceElementLookup(reg *ragel.TokenRegisters, t ragel.SyntaxToken) {
	(*argumentState)(reg).elementToken(t, argumentClass(t))
}

func reduceElementLookupLexical(reg *ragel.TokenRegisters, t ragel.SyntaxToken, raw []byte, unedited bool) {
	a := (*argumentState)(reg)
	if t.ASCIIWord() {
		switch a[argCount] {
		case 0:
			if unedited && len(raw) > 0 && len(raw) <= 16 {
				a[argFirstCall], a[argSecondCall] = packRegBytes16(0, 0, raw)
				a[argCallee] = uint64(len(raw))
			} else {
				a[argCallee] = 0xff
			}
		case 13:
			if unedited && a[argCallee] > 0 && a[argCallee] <= 16 && eqRegBytes16(a[argFirstCall], a[argSecondCall], int(a[argCallee]), raw) {
				a[argStyleCall] = 1
			}
		}
	}
	a.accept(t, argumentClass(t))
}

func (a *argumentState) elementToken(t ragel.SyntaxToken, c byte) {
	if t.ASCIIWord() {
		pos := uint64(t.Start())<<32 | uint64(t.End())
		switch a[argCount] {
		case 0:
			a[argFirstCall] = pos
		case 13:
			a[argSecondCall] = pos
		}
	}
	a.accept(t, c)
}

func (a *argumentState) mayBindElementLookup(s *ragel.SyntaxSummary) bool {
	m := &s.Markup
	if s.Status.Incomplete() || m.Status != ragel.SyntaxComplete || m.Elements != 1 || m.Opened != 1 || m.Closed != 1 || m.Attributes != 0 || m.Recoveries != 0 ||
		a[argEnd] != s.Bytes || a[argCount] != 18 && !(a[argCount] == 19 && a.tail(0) == ';') {
		return false
	}
	if !(a.at(1) == '=' && a.at(2) == '<' && argumentName(a.at(3)) && a.at(4) == '>' && a.at(5) == argDialog &&
		a.at(6) == '<' && a.at(7) == '/' && a.at(8) == a.at(3) && a.at(9) == '>' && a.at(10) == ';' &&
		argumentName(a.at(11)) && a.at(12) == '[' && a.at(14) == ']' && a.at(15) == '(' && a.roleAt(16) == argNumber && a.roleAt(17) == ')') {
		return false
	}
	left, right := a[argFirstCall], a[argSecondCall]
	lStart, lEnd := uint32(left>>32), uint32(left)
	rStart, rEnd := uint32(right>>32), uint32(right)
	return lEnd > lStart && lEnd-lStart <= 16 && rEnd > rStart && rEnd-rStart <= 16
}

// Bind one element's text to the key of an immediately following
// computed invocation. Markup must independently close the same tag.
// Compare variable spellings case-sensitively, not by folded token ID.
func (a *argumentState) elementLookup(s *ragel.SyntaxSummary, f *ragel.FieldSyntax, raw string) bool {
	m := &s.Markup
	if s.Status.Incomplete() || m.Status != ragel.SyntaxComplete || m.Elements != 1 || m.Opened != 1 || m.Closed != 1 || m.Attributes != 0 || m.Recoveries != 0 ||
		a[argEnd] != s.Bytes || a[argCount] != 18 && !(a[argCount] == 19 && a.tail(0) == ';') {
		return false
	}
	if a.at(1) != '=' || a.at(2) != '<' || !argumentName(a.at(3)) || a.at(4) != '>' || a.at(5) != argDialog ||
		a.at(6) != '<' || a.at(7) != '/' || a.at(8) != a.at(3) || a.at(9) != '>' || a.at(10) != ';' ||
		!argumentName(a.at(11)) || a.at(12) != '[' || a.at(14) != ']' || a.at(15) != '(' || a.roleAt(16) != argNumber || a.roleAt(17) != ')' {
		return false
	}
	left, right := a[argFirstCall], a[argSecondCall]
	name := sourceWord(raw, f, uint32(left>>32), uint32(left))
	return name != "" && name == sourceWord(raw, f, uint32(right>>32), uint32(right))
}

// A repeated closing element may interrupt both halves of the same
// tag. The ordinary markup recognizer can recover at the inner end
// without linking either half to the call. Keep a folded short-word ID
// for the repeated element. Its prefix cannot also start the server
// grammar. No text is removed, copied or rescanned.
const (
	// Bit 19 is above every server-binding state. The counter indexes
	// token roles and never stores an offset into a transient buffer.
	wrappedStart  uint64 = 1 << 19
	wrappedOwner  byte   = 0xfe
	wrappedScript byte   = 0xff
)

var wrappedRoles = [...]byte{
	'>', wrappedScript, '<', '/', wrappedOwner, '>', '>',
	argDialog, '(', argNumber, ')', ';',
	'<', '<', '/', wrappedOwner, '>', '/', wrappedScript, '<', '/', wrappedOwner, '>', '>',
}

const wrappedDone = wrappedStart + uint64(len(wrappedRoles))

// Require the same interrupted name on both sides of a complete,
// standalone invocation. Only the number and terminator are optional.
func wrappedStep(state uint64, c byte, gap, same, script bool) uint64 {
	if gap || state < wrappedStart || state >= wrappedDone {
		return 0
	}
	want := wrappedRoles[state-wrappedStart]
	switch want {
	case wrappedOwner:
		if !same {
			return 0
		}
	case wrappedScript:
		if !script {
			return 0
		}
	default:
		if want == argNumber && c == ')' || want == ';' && c == '<' {
			return state + 2
		}
		if c != want {
			return 0
		}
	}
	return state + 1
}

func (a *argumentState) wrappedCallBound(s *ragel.SyntaxSummary) bool {
	return a[argFacts]>>bindingShift == wrappedDone && a[argFirstCall] != 0 && a[argEnd] == uint64(s.Processed) && !s.Status.Incomplete() && !s.Markup.Status.Incomplete()
}

// Use the parser's attribute intervals on the very same field view.
// Never combine a type or permission from one element with another's
// resource. An encoded attribute name cannot supply this binding.
func (views *fieldProjections) legacyPlugin(raw string, s *ragel.SyntaxSummary, f *ragel.FieldSyntax, attrs *ragel.HTMLAttributeSet, resources *ragel.ResourceRelationSet) bool {
	if attrs.Count != 2 || len(raw) > 384 || resources.Seen != resources.Count || resources.Count > 1 {
		return false
	}
	var buf [384]byte
	view := views.resourceElementView(raw, f, s.Processed, buf[:0])
	if view == nil {
		return false
	}
	end := attrs.Spans[0].TagTo
	if end == 0 || int(end) > len(view) || view[end-1] != '>' {
		return false
	}
	object := httpHasPrefixFold(view, "<object")
	tail := view[end:]
	if object {
		if !httpEqualFold(tail, "</object>") || s.Markup.Status != ragel.SyntaxComplete || s.Markup.Recoveries != 0 {
			return false
		}
	} else if !httpHasPrefixFold(view, "<embed") {
		return false
	} else if httpEqualFold(tail, "</embed>") {
		// HTML treats embed as void. Tolerate precisely the surplus
		// closing tag when the opening element itself needed no repair.
		if s.Markup.Recoveries > 1 {
			return false
		}
	} else if s.Markup.Status != ragel.SyntaxComplete || s.Markup.Recoveries != 0 || !inertElementTail(tail) {
		return false
	}
	var permit, external bool
	for _, a := range attrs.Spans[:2] {
		if a.Recovered || a.TagFrom != 0 || a.TagTo != end || a.From >= a.To || a.To > end {
			return false
		}
		key := []byte(sourceSpan(raw, f, a.NameFrom, a.NameTo, 18))
		value := view[a.From:a.To]
		switch {
		case object && httpEqualFold(key, "type"):
			permit = httpEqualFold(value, "text/x-scriptlet")
		case !object && httpEqualFold(key, "allowscriptaccess"):
			permit = httpEqualFold(value, "always")
		case object && httpEqualFold(key, "data") || !object && httpEqualFold(key, "src"):
			r := &resources.Spans[0]
			external = resources.Count == 1 && r.Use == ragel.ResourceEmbed && r.Kind == ragel.ResourceHTTP && r.Authority &&
				r.TagFrom == 0 && r.TagTo == end && r.NameFrom == a.NameFrom && !r.Ambiguous && !r.Recovered && remotePlugin(value)
		case !object && httpEqualFold(key, "code"):
			external = resources.Count == 0 && remotePlugin(value)
		}
	}
	return permit && external
}

func inertElementTail(tail []byte) bool {
	for _, c := range tail {
		switch c {
		case ' ', '\t', '.', ',', '!', '?':
		default:
			return false
		}
	}
	return true
}

func remotePlugin(v []byte) bool {
	switch {
	case httpHasPrefixFold(v, "https://"):
		v = v[8:]
	case httpHasPrefixFold(v, "http://"):
		v = v[7:]
	default:
		return false
	}
	return len(v) > 0 && (isASCIIAlphaByte(v[0]) || jsonDigit(v[0]) || v[0] == '[')
}

// Interpret parser offsets only against a view we can reproduce exactly.
// No entity decoding or recursive unescaping is allowed at this layer.
func (views *fieldProjections) resourceElementView(raw string, f *ragel.FieldSyntax, processed uint32, scratch []byte) []byte {
	if len(raw) > cap(scratch) {
		return nil
	}
	var view []byte
	if f != nil && f.Changes != 0 {
		if f.Encoding != ragel.FieldPercent && f.Encoding != ragel.FieldForm {
			return nil
		}
		var ok bool
		view, ok = views.text(unsafeStrBytes(raw), nil, nil, f.Encoding == ragel.FieldForm, scratch[:0])
		if !ok {
			return nil
		}
	} else {
		view = append(scratch[:0], raw...)
	}
	if len(view) != int(processed) {
		return nil
	}
	return view
}

// A legacy image source cannot establish execution in a modern browser.
// Report only a literal script scheme with a complete property write on
// the same owned attribute. Never count this as a direct invocation.
func (views *fieldProjections) legacyMediaWrite(raw string, s *ragel.SyntaxSummary, f *ragel.FieldSyntax, resources *ragel.ResourceRelationSet) bool {
	if resources == nil || resources.Seen != 1 || resources.Count != 1 || s.Markup.Elements != 1 ||
		s.Markup.Attributes != 1 || s.Markup.Status != ragel.SyntaxComplete || s.Markup.Recoveries != 0 {
		return false
	}
	r := &resources.Spans[0]
	if r.Use != ragel.ResourceMedia || r.Site != ragel.ResourceAttribute || r.Recovered || r.Ambiguous || r.Authority ||
		r.Kind != ragel.ResourceScriptURI && r.Kind != ragel.ResourceOtherScheme || r.Quote == 0 ||
		r.TagFrom != 0 || r.TagTo != s.Processed || r.From >= r.SchemeTo || r.SchemeTo >= r.To || r.To >= r.TagTo ||
		!httpEqualFold([]byte(sourceWord(raw, f, r.NameFrom, r.NameTo)), "src") {
		return false
	}
	var buf [384]byte
	view := views.resourceElementView(raw, f, s.Processed, buf[:0])
	// The resource parser has already classified the owning element.
	// FieldPercent preserves a form separator. Only an unchanged source
	// plus is eligible here, never a percent-encoded literal plus.
	if !httpHasPrefixFold(view, "<img") || r.NameFrom <= 4 || r.NameFrom >= r.From {
		return false
	}
	for i := uint32(4); i < r.NameFrom; i++ {
		if view[i] != ' ' && view[i] != '\t' && !(view[i] == '+' && f != nil && f.Encoding == ragel.FieldPercent && sourceWord(raw, f, i, i+1) == "+") {
			return false
		}
	}
	if view[len(view)-1] != '>' {
		return false
	}
	scheme := view[r.From:r.SchemeTo]
	if !httpEqualFold(scheme, "livescript:") && !httpEqualFold(scheme, "mocha:") && !httpEqualFold(scheme, "javascript:") {
		return false
	}
	body := bytes.TrimSpace(view[r.SchemeTo:r.To])
	body = bytes.TrimSpace(bytes.TrimSuffix(body, []byte(";")))
	target, value, ok := bytes.Cut(body, []byte("="))
	if !ok {
		return false
	}
	owner, key, ok := bytes.Cut(bytes.TrimSpace(target), []byte("."))
	if !ok || string(owner) != "document" && string(owner) != "window" || len(key) == 0 || !isASCIIAlphaByte(key[0]) {
		return false
	}
	for _, ch := range key[1:] {
		if !isASCIIAlphaByte(ch) && !jsonDigit(ch) && ch != '_' && ch != '$' {
			return false
		}
	}
	value = bytes.TrimSpace(value)
	return string(value) == "true" || string(value) == "false" || unsignedDecimal(value)
}

var (
	inertTailClassMask = ragel.BuildByteSetMask(" \t.,!?")
	domKeyIdentFirst   = ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	domKeyIdentRest    = ragel.BuildByteSetMask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
)

func rawPluginPrefix(obs ragel.ReductionFacts, attrs *ragel.HTMLAttributeSet, wantEmbed, wantObject bool) bool {
	if attrs == nil {
		return false
	}
	var tagLen uint32
	switch attrs.RootTagVocab {
	case vocabEmbed:
		if !wantEmbed {
			return false
		}
		tagLen = 5
	case vocabObject:
		if !wantObject {
			return false
		}
		tagLen = 6
	default:
		return false
	}
	r0, r1, ok0 := obs.RawRange(0, 1)
	if !ok0 || r0 != 0 || (r1 != 1 && r1 != 3) {
		return false
	}
	t0, t1, ok1 := obs.RawRange(1, 1+tagLen)
	return ok1 && t0 == r1 && t1-t0 == tagLen
}

func rawUneditedSpan(obs ragel.ReductionFacts, from, to, limit uint32) bool {
	if from >= to || to-from > limit {
		return false
	}
	rf, rt, ok := obs.RawRange(from, to)
	return ok && rt-rf == to-from
}

func embeddedAccessFacts(obs ragel.ReductionFacts, s *ragel.SyntaxSummary, outWidth int) bool {
	if outWidth < 32 {
		return false
	}
	var resBuf ragel.ResourceRelationSet
	var attrBuf ragel.HTMLAttributeSet
	resources := obs.ResourceRelations().Read(&resBuf)
	attrs := obs.HTMLAttributes().Read(&attrBuf)
	if !rawPluginPrefix(obs, attrs, true, true) {
		return false
	}
	if resources == nil || s.Status.Incomplete() || s.Markup.Elements != 1 ||
		s.Markup.Attributes < 2 || s.Markup.Attributes > ragel.MaxHTMLAttributes {
		return false
	}
	if attrs == nil || attrs.Seen != attrs.Count || attrs.Count != s.Markup.Attributes || attrs.Count > ragel.MaxHTMLAttributes {
		return false
	}
	if attrs.Count == 2 && legacyPluginFacts(obs, s, attrs, resources, outWidth) {
		return true
	}
	if resources.Seen != 1 || resources.Count != 1 || s.Markup.Status != ragel.SyntaxComplete ||
		s.Markup.Recoveries != 0 || !rawPluginPrefix(obs, attrs, true, false) {
		return false
	}
	r := &resources.Spans[0]
	if r.Use != ragel.ResourceEmbed || r.Kind != ragel.ResourceHTTP || !r.Authority || r.Recovered || r.Ambiguous ||
		r.SchemeTo == 0 || r.SchemeTo >= r.To || r.To-r.SchemeTo <= 2 ||
		r.TagFrom != 0 || r.TagTo != s.Processed || r.NameVocab != vocabSrc ||
		!rawUneditedSpan(obs, r.NameFrom, r.NameTo, 16) || !r.RemoteHostRawOK {
		return false
	}
	granted := false
	for i := range attrs.Spans[:attrs.Count] {
		p := &attrs.Spans[i]
		if p.Recovered || p.TagFrom != r.TagFrom || p.TagTo != r.TagTo {
			return false
		}
		if p.NameVocab != vocabAllowScriptAccess || !rawUneditedSpan(obs, p.NameFrom, p.NameTo, 17) {
			continue
		}
		if granted || p.ValueVocab != vocabAlways || !rawUneditedSpan(obs, p.From, p.To, 16) {
			return false
		}
		granted = true
	}
	return granted
}

func externalStyleBindingFacts(obs ragel.ReductionFacts, s *ragel.SyntaxSummary) bool {
	var resBuf ragel.ResourceRelationSet
	resources := obs.ResourceRelations().Read(&resBuf)
	if resources == nil || s.Status.Incomplete() || s.Markup.Recoveries != 0 || s.CSS.Status != ragel.SyntaxComplete ||
		s.CSS.Recoveries != 0 || s.CSS.Escapes != 0 || s.CSS.Declarations == 0 || resources.Count > ragel.MaxResourceSpans {
		return false
	}
	for _, r := range resources.Spans[:resources.Count] {
		if r.Use != ragel.ResourceCSSURL || (r.Site != ragel.ResourceStyleBody && r.Site != ragel.ResourceInlineCSS) ||
			r.Kind != ragel.ResourceHTTP || !r.Authority || r.Ambiguous || r.Recovered || r.PropertyTo > r.NameFrom || r.CallTo <= r.To || r.CallTo > s.Processed {
			continue
		}
		if !rawUneditedSpan(obs, r.PropertyFrom, r.PropertyTo, 16) {
			continue
		}
		if r.PropertyVocab == vocabMozBinding ||
			r.PropertyVocab == vocabBehavior && r.To >= 4 && r.Suffix4Vocab == vocabHTC && rawUneditedSpan(obs, r.To-4, r.To, 4) {
			return true
		}
	}
	return false
}

func (a *argumentState) elementLookupFacts(s *ragel.SyntaxSummary) bool {
	m := &s.Markup
	if s.Status.Incomplete() || m.Status != ragel.SyntaxComplete || m.Elements != 1 || m.Opened != 1 || m.Closed != 1 || m.Attributes != 0 || m.Recoveries != 0 ||
		a[argEnd] != s.Bytes || a[argCount] != 18 && !(a[argCount] == 19 && a.tail(0) == ';') {
		return false
	}
	if a.at(1) != '=' || a.at(2) != '<' || !argumentName(a.at(3)) || a.at(4) != '>' || a.at(5) != argDialog ||
		a.at(6) != '<' || a.at(7) != '/' || a.at(8) != a.at(3) || a.at(9) != '>' || a.at(10) != ';' ||
		!argumentName(a.at(11)) || a.at(12) != '[' || a.at(14) != ']' || a.at(15) != '(' || a.roleAt(16) != argNumber || a.roleAt(17) != ')' {
		return false
	}
	return a[argStyleCall] == 1
}

func legacyPluginFacts(obs ragel.ReductionFacts, s *ragel.SyntaxSummary, attrs *ragel.HTMLAttributeSet, resources *ragel.ResourceRelationSet, outWidth int) bool {
	if attrs.Count != 2 || outWidth > 384 || resources.Seen != resources.Count || resources.Count > 1 {
		return false
	}
	if cov := obs.Coverage(); cov.Mapped && cov.Changes != 0 && cov.Encoding != ragel.FieldPercent && cov.Encoding != ragel.FieldForm {
		return false
	}
	end := attrs.Spans[0].TagTo
	if end == 0 || end > s.Processed || !attrs.RootClosed || attrs.RootTagEnd != end {
		return false
	}
	object := attrs.RootTagVocab == vocabObject
	if object {
		if !attrs.RootMatchedClose || s.Markup.Status != ragel.SyntaxComplete || s.Markup.Recoveries != 0 {
			return false
		}
	} else if attrs.RootTagVocab != vocabEmbed {
		return false
	} else if attrs.RootMatchedClose {
		if s.Markup.Recoveries > 1 {
			return false
		}
	} else if s.Markup.Status != ragel.SyntaxComplete || s.Markup.Recoveries != 0 || !attrs.RootInertTail {
		return false
	}
	var permit, external bool
	for _, a := range attrs.Spans[:2] {
		if a.Recovered || a.TagFrom != 0 || a.TagTo != end || a.From >= a.To || a.To > end {
			return false
		}
		if !rawUneditedSpan(obs, a.NameFrom, a.NameTo, 18) {
			continue
		}
		switch {
		case object && a.NameVocab == vocabType:
			permit = a.ValueVocab == vocabScriptlet
		case !object && a.NameVocab == vocabAllowScriptAccess:
			permit = a.ValueVocab == vocabAlways
		case object && a.NameVocab == vocabData || !object && a.NameVocab == vocabSrc:
			r := &resources.Spans[0]
			external = resources.Count == 1 && r.Use == ragel.ResourceEmbed && r.Kind == ragel.ResourceHTTP && r.Authority &&
				r.TagFrom == 0 && r.TagTo == end && r.NameFrom == a.NameFrom && !r.Ambiguous && !r.Recovered && a.RemoteHostOK
		case !object && a.NameVocab == vocabCode:
			external = resources.Count == 0 && a.RemoteHostOK
		}
	}
	return permit && external
}

func legacyMediaWriteFacts(obs ragel.ReductionFacts, s *ragel.SyntaxSummary) bool {
	var resBuf ragel.ResourceRelationSet
	var attrBuf ragel.HTMLAttributeSet
	resources := obs.ResourceRelations().Read(&resBuf)
	attrs := obs.HTMLAttributes().Read(&attrBuf)
	if resources == nil || attrs == nil || resources.Seen != 1 || resources.Count != 1 || s.Markup.Elements != 1 ||
		s.Markup.Attributes != 1 || s.Markup.Status != ragel.SyntaxComplete || s.Markup.Recoveries != 0 {
		return false
	}
	if cov := obs.Coverage(); cov.Mapped && cov.Changes != 0 && cov.Encoding != ragel.FieldPercent && cov.Encoding != ragel.FieldForm {
		return false
	}
	r := &resources.Spans[0]
	if r.Use != ragel.ResourceMedia || r.Site != ragel.ResourceAttribute || r.Recovered || r.Ambiguous || r.Authority ||
		r.Kind != ragel.ResourceScriptURI && r.Kind != ragel.ResourceOtherScheme || r.Quote == 0 ||
		r.TagFrom != 0 || r.TagTo != s.Processed || r.From >= r.SchemeTo || r.SchemeTo >= r.To || r.To >= r.TagTo ||
		r.NameVocab != vocabSrc || !rawUneditedSpan(obs, r.NameFrom, r.NameTo, 16) {
		return false
	}
	if attrs.RootTagVocab != vocabImg || !attrs.RootLeadGapClean || !attrs.RootClosed || attrs.RootTagEnd != s.Processed ||
		r.NameFrom <= 4 || r.NameFrom >= r.From {
		return false
	}
	if r.SchemeVocab != vocabLiveScript && r.SchemeVocab != vocabMocha && r.SchemeVocab != vocabJavaScript {
		return false
	}
	return r.MemberAssignLiteral && (r.AssignOwnerVocab == vocabDocument || r.AssignOwnerVocab == vocabWindow)
}
