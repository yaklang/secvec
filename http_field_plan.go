//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

const (
	mediaToken = `[a-zA-Z0-9]+(?:[.+-][a-zA-Z0-9]+)*`
	mediaRange = `(?:` + mediaToken + `/(?:` + mediaToken + `|\*)|\*/\*)`
	langRange  = `(?:[a-zA-Z]{1,8}(?:-[a-zA-Z0-9]{1,8})*|\*)`
	quality    = `(?: *; *[qQ]=(?:0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?))?`
)

var negotiationForms = compileWireForms(
	mediaRange+quality+`(?: *, *`+mediaRange+quality+`)*`,
	langRange+quality+`(?: *, *`+langRange+quality+`)*`,
)

// Pre-scan masks follow computeBytePresenceMask. The stream itself
// preserves case. Project the exact mask without revisiting the bytes.
func foldPreScanMask(m *[4]uint64) {
	const upper uint64 = 0x3ffffff << ('A' - 64)
	m[1] = m[1]&^upper | (m[1]&upper)<<32
}

func (m *httpFieldMeta) acceptsNegotiation(name string, raw []byte, rm *[4]uint64, haveMask *bool) bool {
	if len(raw) < 3 || len(raw) > 384 {
		return false
	}
	if m.wireForm == 0 {
		forms := m.wireFacts(negotiationForms, raw, rm, haveMask, nil)
		// Preserve independent negative evidence at the field boundary.
		if forms != 0 && ((maskHas(rm, '.') && hasTailExecExt(raw)) ||
			(len(raw) <= 4 && dosReservedDeviceProof(raw).family != "")) {
			forms = 0
		}
		m.wireForm = formChecked | uint16(forms)
	}
	return (name == "accept" && m.wireForm&1 != 0) ||
		(name == "accept-language" && m.wireForm&2 != 0)
}

func (m *httpFieldMeta) cookieWireForm(raw []byte, rm *[4]uint64, haveMask *bool) uint16 {
	m.wireFacts(cookieForms, raw, rm, haveMask, nil)
	if m.wireForm&formKeyHex != 0 && (hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw)) {
		m.wireForm &^= formKeyHex
	}
	return m.wireForm
}

func (m *httpFieldMeta) acceptsCookieForm(raw []byte, rm *[4]uint64, haveMask *bool) bool {
	n := len(raw)
	if n < 6 || n > 256 {
		return false
	}
	forms := m.cookieWireForm(raw, rm, haveMask)
	return (n <= 128 && (forms&formQuotedHex != 0 ||
		n >= 8 && forms&formAnalytics != 0 || n >= 10 && forms&formFBDot != 0)) ||
		(n >= 8 && forms&formHexParts != 0) || (n >= 36 && forms&formKeyHex != 0)
}

func (m *httpFieldMeta) acceptsKeyHex(raw []byte, rm *[4]uint64) bool {
	return len(raw) >= 36 && len(raw) <= 384 &&
		(maskHas(rm, '?') || maskHas(rm, '%')) && m.cookieWireForm(raw, rm, nil)&formKeyHex != 0
}

// cookieToken interprets only shape bits. Opaque values still need the
// field's independent transfer, prototype and execution evidence checks.
// Raw and decoded output bits belong to separate views of the same field.
func (m *httpFieldMeta) cookieToken(b []byte, mask *[4]uint64, decoded, allowSensor bool) bool {
	n := len(b)
	if n < 16 || mask[0]&nonCleanCookieTildeB64Mask0|mask[1]&(nonCleanCookieTildeB64Mask1&^(1<<('|'&63)))|mask[2]|mask[3] != 0 {
		return false
	}
	c := b[0]
	var need uint16
	if !maskHas(mask, '|') && c != '/' && c != '-' && c != 'P' && c|32 != 'g' && c|32 != 'y' && c|32 != 'r' &&
		(n < 263 || b[257] != 'u') {
		if !maskHas(mask, '=') {
			return true
		}
		need = formPadded
	}
	if allowSensor && n >= 36 && n <= 2048 && maskHas(mask, '~') {
		need |= formSensor
	}
	if need == 0 {
		return false
	}
	if !decoded {
		return m.cookieWireForm(b, mask, nil)&need != 0
	}
	if m.normCookieForm == 0 {
		m.normCookieForm = formChecked | uint16(cookieForms.Classify(b))
	}
	return m.normCookieForm&need != 0
}

// A literal containing letters can only be in a key. Test the independent
// prototype evidence across the wire value without treating the grammar's
// own empty array delimiter as a key. No member or escape is reparsed.
func (m *httpFieldMeta) acceptsNumericMap(raw []byte, rm *[4]uint64, haveMask *bool) bool {
	if len(raw) < 8 || len(raw) > 4096 || m.cookieWireForm(raw, rm, haveMask)&formNumericMap == 0 {
		return false
	}
	return !m.containsKey(raw, rm, false)
}

// The grammar's output belongs to this exact, complete wire value.
// A transformed field, pair, name or truncated value has another owner.
func (m *httpFieldMeta) containsKey(b []byte, mask *[4]uint64, brackets bool) bool {
	if len(b) < 5 {
		return false
	}
	if brackets && (maskHas(mask, '[') || maskHas(mask, ']')) {
		return true
	}
	if m != nil && m.cookieProjection != 0 && m.wireForm&formChecked != 0 && !m.truncated && m.component == httpValueOnly {
		return m.wireForm&formContainsKey != 0
	}
	bits, _ := prototypeOnly.MatchesMasked(b, mask)
	return bits&(1<<factPrototype) != 0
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
	if meta.wireForm&formChecked != 0 && meta.wireForm&formDelimited == 0 {
		return false
	}
	// The only allowed escapes are a separator and a slash. Neither
	// may open the first item. In particular an already projected
	// record starting with an escaped bracket cannot start a list.
	if raw[0] == '%' {
		return false
	}
	view, vm := raw, rm
	reject := false
	check := func(part ragel.WordSpan) {
		if !reject && !cleanIdentifierSpan(view, part) {
			reject = true
		}
	}
	if maskHas(rm, '%') {
		a := w.reserveLayer(meta, lane, n)
		view = a.data[:n]
		field := cookieParts.StartPercent(eng.identifierWords, containerPlan, view, nil)
		if err := field.ObserveLexicon(recordWords, &a.words); err != nil {
			panic(err)
		}
		status := field.Feed(raw, true, check)
		a.layer = field.Projection()
		w.fieldViews(meta).lane[0] = a.layer
		if status != 0 || reject || field.Parts.Bits[0]&(1<<factPrototype) != 0 {
			return false
		}
		view, vm = view[:field.Parts.Bytes], &field.Parts.Mask
	} else {
		cur := cookieParts.Start(eng.identifierWords)
		if cur.Feed(raw, nil, true, check) != 0 || reject || cur.Bits[0]&(1<<factPrototype) != 0 {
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

var labelShape = compileWireForms(
	`[a-zA-Z0-9_.]{24,}-[0-9]{10}-1\.[a-zA-Z0-9_.-]+`,
	`[a-zA-Z0-9_.:|#$*-]*\.\.[a-zA-Z0-9_.:|#$*-]*`,
	`[a-zA-Z0-9_.:|#$-]*--[a-zA-Z0-9_.:|#$-]*`,
	`(?:[a-zA-Z0-9_:.-]|\$[A-Za-z_])+`,
	`(?i:http|data:|phar:|file:)[a-zA-Z0-9_.:|#-]*`,
)
var labelVersion = compileWireForms(`FPID[0-9]\.[0-9]\.`)
var labelToken = compileWireForms(`(?:[A-Za-z0-9+/_-]|%2[FfBb])+`)
var labelTimestamp = compileWireForms(`=*(?:%3[Dd])*\.[0-9]{9,13}`)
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
		words.projectHTTPWords(raw, getHTTPFastScalarTables(eng))
		t := words.lowerTail
		if words.ok && words.pairs&pairDots == 0 && t >= 2 && t <= 8 && n-t > 1 && raw[n-t-1] == '.' &&
			!isExecExt(raw[n-t:]) && !meta.containsKey(raw, rm, true) {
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
		labelShape.Classify(raw)&(labelSigned|labelDoubleDot) == labelSigned && !meta.containsKey(raw, rm, true) {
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
			labelShape.Classify(raw)&(labelDoubleDot|labelDoubleDash|labelVariables) == labelVariables && !meta.containsKey(raw, rm, true) {
			return true
		}
	}
	if n >= 12 && n <= 512 && maskHas(rm, '#') && raw[n-1] != '#' && raw[n-1] != '.' {
		const hashAllowed0 = (uint64(0x3ff) << '0') | (1 << '#') | (1 << '-') | (1 << '.') | (1 << ':')
		const hashAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
		if (rm[0]&^hashAllowed0) == 0 && (rm[1]&^hashAllowed1) == 0 && labelShape.Classify(raw)&(labelDoubleDot|labelDoubleDash|labelScheme) == 0 &&
			!meta.containsKey(raw, rm, true) {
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

var identifierForms = compileWireForms(
	`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*`,
	`[A-Za-z0-9_-]+`,
	`[A-Za-z0-9-]+`,
	`[A-Za-z0-9_.-]*(?i:`+prototypePattern+`)[A-Za-z0-9_.-]*`,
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

// An address is eligible only for a complete mailbox and a permitted
// terminal label. The second output suppresses all excluded suffixes
// in the same traversal, even on names with multiple labels.
var addressForms = compileWireForms(
	`[A-Za-z0-9_](?:[a-zA-Z0-9+._-]*[a-zA-Z0-9_+-])?@[a-zA-Z0-9][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+)*\.[a-zA-Z]{2,12}`,
	`[a-zA-Z0-9+._@-]*\.(?:`+execExtensions+`|(?i:local|localhost|internal))`,
)

func isStrictCleanEmailAddr(view []byte, vm *[4]uint64) bool {
	const emailAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.')
	const emailAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^emailAllowed0) != 0 || (vm[1]&^emailAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	return addressForms.Classify(view) == 1
}

// Match complete header values, including their permitted alphabets.
// Parentheses in the product grammar are not recursive. The second
// output in each classifier is a veto, even on a valid first output.
const (
	productText = `[-A-Za-z0-9 +./_]`
	commentText = `[-A-Za-z0-9 +,./:;_]`
	commentForm = `\(` + commentText + `*\)`
	hintText    = `[-A-Za-z0-9 +(),./:;=?_]`
)

var productForms = compileWireForms(
	`Mozilla/5\.0 `+commentForm+`(?:`+productText+`|`+commentForm+`)*`,
	`.*(?:[;,][;,]|\.\.|//|--|(?i:compatible)).*`,
)
var hintForms = compileWireForms(
	`"`+hintText+`*(?:"`+hintText+`*"`+hintText+`*)*"`,
	`.*(?:/.*/|\.\.|--).*`,
)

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

func (m *httpFieldMeta) userAgent(raw []byte) bool {
	return len(raw) >= 24 && len(raw) <= 384 && m.wireFacts(productForms, raw, nil, nil, nil) == 1
}

func (m *httpFieldMeta) clientHint(raw []byte, short bool) bool {
	if short && len(raw) == 2 {
		return string(raw) == `""` || string(raw) == "?0" || string(raw) == "?1"
	}
	return len(raw) >= 4 && len(raw) <= 256 && m.wireFacts(hintForms, raw, nil, nil, nil) == 1
}

func (m *httpFieldMeta) dollarCookie(raw []byte, mask *[4]uint64) bool {
	// Plain labels are already a subset of the pipe alphabet.
	// A complete pair also carries its key and assignment delimiter.
	return m.component == httpValueOnly && len(raw) >= 6 && len(raw) <= 96 && maskHas(mask, '$') && m.cookieWireForm(raw, mask, nil)&formLabelDollar != 0
}

// Delimiters have distinct roles. Only transport-decoded semicolons with
// alphanumeric neighbours may separate labels. A parenthesized label is
// flat and follows a space. Dollar suffixes have their own alphabet.
const (
	labelUnquoted labelSyntaxBits = 1 << iota
	labelParentheses
	labelBadSeparator
	labelDollarWord
	labelReservedWord
	labelProjected
)

var labelForms = compileWireForms(
	`[^"]*`,
	`(?:[^()]| \([A-Za-z ]*\))*`,
	`(?s:;.*|.*;|.*(?:[^A-Za-z0-9];|;[^A-Za-z0-9]).*)`,
)
var labelSuffixes = compileWireForms(
	`(?:[^$]|\$[A-Za-z0-9_])*`,
	`(?s:.*\$(?i:_get|_post|_request|_cookie|_server|_files|globals|argv|ifs|path).*)`,
)

func (s labelSyntaxBits) dollar() bool {
	return s&(labelDollarWord|labelReservedWord) == labelDollarWord
}

// Keys are (wire or normalized, entire value or quote interior). A private
// admission spelling has no owner and cannot populate these four slots.
func (v *fieldProjections) labelSyntax(b []byte, decoded, interior bool) labelSyntaxBits {
	i := 0
	if decoded {
		i = 1
	}
	if interior {
		i += 2
	}
	if v != nil && v.labels[i] != 0 {
		return v.labels[i]
	}
	// High octets are opaque outside the ASCII-only telemetry grammar.
	// They cannot satisfy an identifier next to a dollar or separator.
	body, suffix := labelForms.ClassifyWithOpaque(b, labelSuffixes, 127)
	x := labelProjected | labelSyntaxBits(body) | labelSyntaxBits(suffix)*labelDollarWord
	if v != nil {
		v.labels[i] = x
	}
	return x
}

// The scheme spelling here is case sensitive. A header projected as
// a pair or a truncated span is independent of the exposed value.
var pageSchemes = compileWireForms("http://", "https://")

const webTLS uint16 = 1 << 1

func webPrefix(raw []byte) uint16 {
	bits, _ := pageSchemes.LongestPrefix(raw)
	return uint16(bits)
}

// Only identical complete Referer views share the prefix result. As with
// negotiation forms, wireForm is bound to a single role and field.
func (m *httpFieldMeta) webReferer(raw []byte, value string) bool {
	if len(raw) < 7 {
		return false
	}
	if len(raw) != len(value) || &raw[0] != &unsafeStrBytes(value)[0] {
		return webPrefix(raw) != 0
	}
	if m.wireForm == 0 {
		m.wireForm = formChecked | webPrefix(raw)
	}
	return m.wireForm&^formChecked != 0
}

// A later reducer may only borrow a layer that this exact field has
// already produced. No prefetch or secondary decode is requested here.
func (w *HTTPRegionWorkspace) committedForm(m *httpFieldMeta, raw []byte) ragel.FormSpelling {
	if m == nil || w.projections.meta != m {
		return ragel.FormSpelling{}
	}
	// Prefer the form lane. The container lane is equivalent only when
	// the recorded plus spelling and original extent agree.
	if f := w.projections.lane[1].FormSpelling(raw); f.Valid() {
		return f
	}
	return w.projections.lane[0].FormSpelling(raw)
}
