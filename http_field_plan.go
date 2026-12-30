//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

func (m *httpFieldMeta) acceptsKeyHexMeta(width int, rm *[4]uint64) bool {
	return width >= 36 && width <= 384 &&
		(maskHas(rm, '?') || maskHas(rm, '%')) &&
		m.wireForm&(cookieplan.FormKeyHex|cookieplan.FormTransferPrefix) == cookieplan.FormKeyHex
}

func (m *httpFieldMeta) cookieWireTokenMeta(width int, mask *[4]uint64, allowSensor bool) bool {
	if !cookieTokenAlphabet(width, mask) {
		return false
	}
	return cookieTokenShape(width, mask, m.wireForm, allowSensor)
}

func cookieTokenAlphabet(n int, mask *[4]uint64) bool {
	return n >= 16 && mask[0]&nonCleanCookieTildeB64Mask0|mask[1]&(nonCleanCookieTildeB64Mask1&^(1<<('|'&63)))|mask[2]|mask[3] == 0
}

func cookieTokenShape(n int, mask *[4]uint64, flags uint16, allowSensor bool) bool {
	return (fielddecision.CookieToken{Length: n, Forms: cookieFormFacts(flags), ValidAlphabet: true, Pipe: maskHas(mask, '|'), Padding: maskHas(mask, '='), Separator: maskHas(mask, '~'), AllowSensor: allowSensor}).Accept()
}

func decodedCookieToken(n int, mask *[4]uint64, flags uint16) bool {
	return cookieTokenAlphabet(n, mask) && cookieTokenShape(n, mask, flags, true)
}

// The grammar's output belongs to this exact, complete wire value.
// A transformed field, pair, name or truncated value has another owner.
func (m *httpFieldMeta) cookieContainsKey(b []byte, mask *[4]uint64, brackets bool) bool {
	if len(b) < 5 {
		return false
	}
	if brackets && (maskHas(mask, '[') || maskHas(mask, ']')) {
		return true
	}
	if m != nil && m.wireForm&formChecked != 0 && !m.truncated && m.component == httpValueOnly {
		return m.wireForm&cookieplan.FormContainsKey != 0
	}
	bits, _ := fieldplan.PrototypeOnly().MatchesMasked(b, mask)
	return bits&(1<<fieldplan.FactPrototype) != 0
}

func (w *HTTPRegionWorkspace) cookieListField(meta *httpFieldMeta, lane int, raw []byte, rm *[4]uint64) bool {
	eng := w.engine
	n := len(raw)
	if n < 8 || n > 512 || (rm[2]|rm[3]) != 0 {
		return false
	}
	const segAllowed0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.') | (1 << '%')
	const segAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
	if (rm[0]&^segAllowed0) != 0 || (rm[1]&^segAllowed1) != 0 {
		return false
	}
	if n >= 3 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' {
		return false
	}
	if eng == nil {
		return false
	}
	if meta.wireForm&formChecked != 0 && meta.wireForm&cookieplan.FormDelimited == 0 {
		return false
	}
	// The only allowed escapes are a separator and a slash. Neither
	// may open the first item. In particular an already projected
	// record starting with an escaped bracket cannot start a list.
	if raw[0] == '%' {
		return false
	}
	view, vm := raw, rm
	if maskHas(rm, '%') {
		a := w.reserveLayer(meta, lane, n)
		view = a.data[:n]
		field := cookieplan.Parts().StartPercent(eng.identifierWords, containerPlan, view, nil)
		if err := field.ObserveLexicon(recordWords, &a.words); err != nil {
			panic(err)
		}
		reject, status := field.FeedWordPrefixes(raw, true, identifierLeadForms, acceptIdentifierWord)
		a.layer = field.Projection()
		w.fieldViews(meta).lane[0] = a.layer
		if status != 0 || reject || field.Parts.Bits[0]&(1<<fieldplan.FactPrototype) != 0 {
			return false
		}
		view, vm = view[:field.Parts.Bytes], &field.Parts.Mask
	} else {
		cur := cookieplan.Parts().Start(eng.identifierWords)
		reject, status := cur.FeedWordPrefixes(raw, nil, true, identifierLeadForms, acceptIdentifierWord)
		if status != 0 || reject || cur.Bits[0]&(1<<fieldplan.FactPrototype) != 0 {
			return false
		}
	}
	return meta.passesEncodedGuard(LocCookie, raw, view, rm, vm) && (!maskHas(vm, '.') || !hasTailExecExt(view))
}

// These grammars are conditional on the committed alphabet. Keeping them
// off the common cookie DFA avoids a product with the numeric map grammar.
const (
	labelSigned uint64 = 1 << iota
	labelDoubleDot
	labelDoubleDash
	labelVariables
	labelScheme
)

var labelShape = fieldplan.CompileWireForms(
	`[a-zA-Z0-9_.]{24,}-[0-9]{10}-1\.[a-zA-Z0-9_.-]+`,
	`[a-zA-Z0-9_.:|#$*-]*\.\.[a-zA-Z0-9_.:|#$*-]*`,
	`[a-zA-Z0-9_.:|#$-]*--[a-zA-Z0-9_.:|#$-]*`,
	`(?:[a-zA-Z0-9_:.-]|\$[A-Za-z_])+`,
	`(?i:http|data:|phar:|file:)[a-zA-Z0-9_.:|#-]*`,
)
var labelVersion = fieldplan.CompileWireForms(`FPID[0-9]\.[0-9]\.`)
var labelToken = fieldplan.CompileWireForms(`(?:[A-Za-z0-9+/_-]|%2[FfBb])+`)
var labelTimestamp = fieldplan.CompileWireForms(`=*(?:%3[Dd])*\.[0-9]{9,13}`)
var labelHead = ragel.Base64Frame{Outer: ragel.Base64Label{IgnoreCRLF: true}, Prefix: "gcp-", MinSize: 18}
var labelLayer = ragel.Base64Label{TrimPadding: true, IgnoreCRLF: true}

var labelID = ragel.Base64Frame{Outer: labelLayer, Prefix: "uid=", MinSize: 48, Inner: &labelLayer}

func (words *httpWordFacts) cookieLabel(raw []byte, rm *[4]uint64, w *HTTPRegionWorkspace, meta *httpFieldMeta) bool {
	eng := w.engine
	n := len(raw)
	if n < 5 || n > 1024 || (rm[2]|rm[3]) != 0 {
		return false
	}
	// Admit a lowercase final label only after the common word plan
	// has checked the entire field, including cross-word delimiters.
	const domAllowed0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
	const domAllowed1 = uint64(0x3ffffff) << ('a' - 64)
	if n <= 64 && maskHas(rm, '.') && rm[0]&^domAllowed0 == 0 && rm[1]&^domAllowed1 == 0 &&
		raw[n-1] != '.' && raw[n-1] != '-' && eng != nil {
		words.projectHTTPWords(raw, fieldplan.HTTPWords())
		t := words.LowerTail
		if words.Accepted && words.Pairs&fieldplan.PairDots == 0 && t >= 2 && t <= 8 && n-t > 1 && raw[n-t-1] == '.' &&
			!isExecExt(raw[n-t:]) && !meta.cookieContainsKey(raw, rm, true) {
			return true
		}
	}
	// The core width counts transmitted bytes, including a complete
	// encoded separator. Padding and timestamp are separate productions.
	if n >= 48 && n <= 128 && raw[0] == 'F' && labelVersion.Classify(raw[:8]) != 0 {
		_, end := labelToken.LongestPrefix(raw[8:])
		if end >= 20 && labelTimestamp.Classify(raw[8+end:]) != 0 && !hasMagicB64OrSerLead(raw[8:8+end]) {
			return true
		}
	}
	if n >= 80 && n <= 768 && maskHas(rm, '-') && maskHas(rm, '.') && !maskHas(rm, '%') &&
		!(raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J') && rm[0]&^domAllowed0 == 0 && rm[1]&^(domAllowed1|(1<<('_'-64))|0x07fffffe) == 0 &&
		labelShape.Classify(raw)&(labelSigned|labelDoubleDot) == labelSigned && !meta.cookieContainsKey(raw, rm, true) {
		return true
	}
	if n >= 8 && n <= 1024 && maskHas(rm, '*') && maskHas(rm, '.') {
		const dyAllowed0 = (uint64(0x3ff) << '0') | (1 << '.') | (1 << '*')
		if (rm[0]&^dyAllowed0) == 0 && rm[1] == 0 && raw[0] >= '0' && raw[0] <= '9' && raw[n-1] >= '0' && raw[n-1] <= '9' && labelShape.Classify(raw)&labelDoubleDot == 0 {
			return true
		}
	}
	// 6. Tealium utag_main: "v_id:<hex>$_sn:<d>$_se:<d>..." (pure [A-Za-z0-9_.\-:$]+ where every '$' is followed by [A-Za-z_]).
	if n >= 16 && n <= 1024 && maskHas(rm, '$') && maskHas(rm, ':') {
		const utagAllowed0 = (uint64(0x3ff) << '0') | (1 << '$') | (1 << '-') | (1 << '.') | (1 << ':')
		const utagAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		if (rm[0]&^utagAllowed0) == 0 && (rm[1]&^utagAllowed1) == 0 && raw[0] != '.' && raw[0] != ':' && raw[n-1] != '.' &&
			labelShape.Classify(raw)&(labelDoubleDot|labelDoubleDash|labelVariables) == labelVariables && !meta.cookieContainsKey(raw, rm, true) {
			return true
		}
	}
	if n >= 12 && n <= 512 && maskHas(rm, '#') && raw[n-1] != '#' && raw[n-1] != '.' {
		const hashAllowed0 = (uint64(0x3ff) << '0') | (1 << '#') | (1 << '-') | (1 << '.') | (1 << ':')
		const hashAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
		if (rm[0]&^hashAllowed0) == 0 && (rm[1]&^hashAllowed1) == 0 && labelShape.Classify(raw)&(labelDoubleDot|labelDoubleDash|labelScheme) == 0 &&
			!meta.cookieContainsKey(raw, rm, true) {
			return true
		}
	}
	// 8. LiveConnect _lc2_fpi ("<12hex>--<26alnum>") & GCP checkout_session_token ("Z2NwL..." -> "gcp-<region>:<ulid>...").
	if n >= 32 && n <= 64 && maskHas(rm, '-') && !maskHas(rm, '.') && !maskHas(rm, '%') {
		const lcAllowed0 = (uint64(0x3ff) << '0') | (1 << '-')
		const lcAllowed1 = (uint64(0x3ffffff) << ('a' - 64))
		if (rm[0]&^lcAllowed0) == 0 && (rm[1]&^lcAllowed1) == 0 && raw[0] != '-' && raw[n-1] != '-' {
			return true
		}
	}
	if n >= 48 && n <= 3072 && raw[0] == 'Z' && raw[1] == '2' && raw[2] == 'N' && raw[3] == 'w' && raw[4] == 'L' {
		const gcpAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << '%')
		const gcpAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		if (rm[0]&^gcpAllowed0) == 0 && (rm[1]&^gcpAllowed1) == 0 {
			view := raw
			if maskHas(rm, '%') {
				var ok bool
				view, _, ok = w.fieldViews(meta).layer(raw, nil, false, printableWirePlan)
				if !ok {
					view = nil
				}
			}
			if len(view) >= 40 {
				var head [18]byte
				facts := labelHead.Project(view[:24], head[:])
				if facts.Status == 0 {
					return true
				}
			}
		}
	}
	// 4. Pinterest _pin_unauth: Base64 of "uid=<base64-of-36char-uuid>" (starts with "dWlkP[A-Z]").
	if n >= 64 && n <= 128 && !maskHas(rm, '%') && !maskHas(rm, '.') &&
		raw[0] == 'd' && raw[1] == 'W' && raw[2] == 'l' && raw[3] == 'k' && raw[4] == 'P' &&
		(raw[5] >= 'A' && raw[5] <= 'Z') &&
		isPureBase64Mask(rm) {
		var body [100]byte
		facts := labelID.Project(raw, body[:])
		return facts.Status == 0 && facts.Written == 36 && isStrictCleanUUIDOrHex(body[:36])
	}
	return false
}

// Project the three overlapping identifier layouts and the shared
// prototype dictionary together. The landmark check is role conditional.
const (
	labelIdentifier uint64 = 1 << iota
	simpleIdentifier
	plainIdentifier
	prototypeIdentifier
)

var identifierForms = fieldplan.CompileWireForms(
	`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*`,
	`[A-Za-z0-9_-]+`,
	`[A-Za-z0-9-]+`,
	`[A-Za-z0-9_.-]*(?i:`+fieldplan.PrototypePattern()+`)[A-Za-z0-9_.-]*`,
)

func isFastZeroSignalIdentifier(loc ParamLocation, raw []byte) bool {
	n := len(raw)
	if n == 0 || n > 64 || loc == LocPath && n >= 8 {
		return false
	}
	roles := identifierForms.Classify(raw)
	if roles&labelIdentifier == 0 || loc == LocPath && roles&simpleIdentifier == 0 {
		return false
	}
	return roles&prototypeIdentifier == 0 || (roles&plainIdentifier != 0 && raw[0]|32 != 'c' && raw[0]|32 != 'p')
}

var addressForms = vecplan.AddressForms()

func isStrictCleanEmailAddr(view []byte, vm *[4]uint64) bool {
	const emailAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.')
	const emailAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^emailAllowed0) != 0 || (vm[1]&^emailAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	return addressForms.Classify(view) == 1
}

var productForms = plans.ProductForms()
var hintForms = plans.ClientHintForms()

// A field has a single wire role. Never assign this result to a
// transformed spelling or a pair. Admission runs first when requested
// and can collect the neutral window and alphabet on the same pass.
func (m *httpFieldMeta) wireFacts(plan *ragel.ASCIIClassifier, raw []byte, rm *[4]uint64, have *bool, win *ragel.SyntaxWindow) uint16 {
	if m.wireForm == 0 {
		var got uint64
		if have != nil && !*have {
			if win != nil {
				*win, got = ragel.ObserveSyntax(raw, plan, rm)
			} else {
				got, *rm = plan.ClassifyWithMask(raw)
			}
			foldPreScanMask(rm)
			*have = true
		} else {
			got = plan.Classify(raw)
		}
		m.wireForm = formChecked | uint16(got)
	}
	return m.wireForm &^ formChecked
}

func (m *httpFieldMeta) dollarCookieMeta(width int, mask *[4]uint64) bool {
	return cookieLabel(width, mask, m.wireForm, m.component == httpValueOnly)
}

const (
	labelUnquoted     = labelSyntaxBits(vecplan.LabelUnquoted)
	labelParentheses  = labelSyntaxBits(vecplan.LabelParentheses)
	labelBadSeparator = labelSyntaxBits(vecplan.LabelBadSeparator)
)

func (s labelSyntaxBits) dollar() bool { return vecplan.LabelSyntaxBits(s).Dollar() }
func (v *fieldProjections) labelSyntax(b []byte, decoded, interior bool) labelSyntaxBits {
	var views *vecplan.LabelViews
	if v != nil {
		views = &v.labels
	}
	return labelSyntaxBits(views.Observe(b, decoded, interior))
}

// The scheme spelling here is case sensitive. A header projected as
// a pair or a truncated span is independent of the exposed value.
const webTLS uint16 = 1 << 1

func webPrefix(raw []byte) uint16 {
	bits, _ := pageSchemes.LongestPrefix(raw)
	return uint16(bits)
}

// Only a complete source record can publish a page binding. Unfolded
// values have a separate identity from the physical header.
func (m *httpFieldMeta) referencePage() bool {
	return m.headerRef != 0 && !m.unfolded && m.wireForm&formChecked != 0 && m.wireForm&^formChecked != 0
}

// CookieValueFacts is the family-independent preselection for one
// committed spelling. Neither grammar nor alphabet alone grants admission.
type CookieValueFacts struct {
	Identifier, NumericMap bool
	Token, SensorToken     bool
	dollar                 bool
}

// DollarLabel is scoped to the value only. Pairs and fragments have their
// own key or separator characters and cannot reuse this observation.
func (v CookieValueFacts) DollarLabel(valueOnly bool) bool { return valueOnly && v.dollar }

func cookieLabel(n int, mask *[4]uint64, forms uint16, valueOnly bool) bool {
	return valueOnly && n >= 6 && n <= 96 && maskHas(mask, '$') && forms&cookieplan.FormLabelDollar != 0
}

// ProjectCookieValue consumes a completed spelling and never interprets
// a transformed spelling as evidence about the original value.
func ProjectCookieValue(v cookieplan.Spelling) (f CookieValueFacts) {
	if !v.Measured {
		return f
	}
	bits := uint16(v.Forms) | formChecked
	n := v.Width
	mask := vecplan.FoldedMask(v.Mask)
	result := fielddecision.CookieAdmission(n, cookieFormFacts(bits))
	f.Identifier = result == fielddecision.CookieIdentifier
	f.NumericMap = result == fielddecision.CookieMap
	f.dollar = cookieLabel(n, &mask, bits, true)
	if cookieTokenAlphabet(n, &mask) {
		f.Token = cookieTokenShape(n, &mask, bits, false)
		f.SensorToken = cookieTokenShape(n, &mask, bits, true)
	}
	return
}
