//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// These are whole wire-value grammars. A match is only a description of
// syntax. Field role, fragmentation, transform limits and evidence checks
// still decide whether a fast path is allowed.
func compileWireForms(exprs ...string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier(exprs, 512)
	if err != nil {
		panic(err)
	}
	return c
}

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

const (
	formAnalytics uint8 = 1 << iota
	formFBDot
	formQuotedHex
	formHexParts
	formKeyHex
	formPadded
	formSensor
)

// Zero, one or two terminal padding bytes per token. Separators are
// grammatical boundaries, including the empty token at either end.
const paddedPart = `[a-zA-Z0-9+/_-]*={0,2}`

var cookieForms = compileWireForms(
	`G[AS][12]\.[0-9]+(?:\.[0-9]+)*`,
	`fb\.[0-9]{2,}(?:\.[0-9]+)*`,
	`"[a-zA-Z0-9_-]{1,24}=[[:xdigit:]-]+"`,
	`[[:xdigit:]-]{1,40}(?:\|[[:xdigit:]-]{1,40})+`,
	`[a-zA-Z0-9+/_-]{16,}(?i:\?key=|%3fkey%3d)[[:xdigit:]]{16,64}`,
	paddedPart+`(?:~`+paddedPart+`)*`,
	`[[:xdigit:]]{16,64}~`+paddedPart+`(?:[~|]`+paddedPart+`)*`,
)

// wireForm is local to one field in one message. A header and a cookie
// cannot share a field. Never use this memo for a transformed track.
const formChecked = 1 << 7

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
		var forms uint64
		if haveMask != nil && !*haveMask {
			forms, *rm = negotiationForms.ClassifyWithMask(raw)
			foldPreScanMask(rm)
			*haveMask = true
		} else {
			forms = negotiationForms.Classify(raw)
		}
		// Preserve independent negative evidence at the field boundary.
		if forms != 0 && ((maskHas(rm, '.') && hasTailExecExt(raw)) ||
			(len(raw) <= 4 && dosReservedDeviceProof(raw).family != "")) {
			forms = 0
		}
		m.wireForm = formChecked | uint8(forms)
	}
	return (name == "accept" && m.wireForm&1 != 0) ||
		(name == "accept-language" && m.wireForm&2 != 0)
}

func (m *httpFieldMeta) cookieWireForm(raw []byte, rm *[4]uint64, haveMask *bool) uint8 {
	if m.wireForm == 0 {
		var forms uint64
		if haveMask != nil && !*haveMask {
			forms, *rm = cookieForms.ClassifyWithMask(raw)
			foldPreScanMask(rm)
			*haveMask = true
		} else {
			forms = cookieForms.Classify(raw)
		}
		if uint8(forms)&formKeyHex != 0 && (hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw)) {
			forms &^= uint64(formKeyHex)
		}
		m.wireForm = formChecked | uint8(forms)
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
	var need uint8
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
		m.normCookieForm = formChecked | uint8(cookieForms.Classify(b))
	}
	return m.normCookieForm&need != 0
}
