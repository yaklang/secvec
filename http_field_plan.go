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
		m.wireForm = formChecked | uint16(forms)
	}
	return (name == "accept" && m.wireForm&1 != 0) ||
		(name == "accept-language" && m.wireForm&2 != 0)
}

func (m *httpFieldMeta) cookieWireForm(raw []byte, rm *[4]uint64, haveMask *bool) uint16 {
	if m.wireForm == 0 {
		var forms uint64
		if haveMask != nil && !*haveMask {
			forms, *rm = cookieForms.ClassifyWithMask(raw)
			foldPreScanMask(rm)
			*haveMask = true
		} else {
			forms = cookieForms.Classify(raw)
		}
		m.wireForm = formChecked | uint16(forms)
	}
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
	bits, _ := prototypeOnly.MatchesMasked(raw, rm)
	return bits&(1<<factPrototype) == 0
}

func isStrictCleanAlnumPipeCookiePreC99(meta *httpFieldMeta, raw []byte, rm *[4]uint64, w *HTTPRegionWorkspace) bool {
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
	var projected []byte
	view := raw
	if maskHas(rm, '%') {
		projected = w.preSkipDecBuf[:n]
		view = projected
	}
	cur := cookieParts.Start(eng.identifierWords)
	reject := false
	status := cur.Feed(raw, projected, true, func(part ragel.WordSpan) {
		if !reject && !cleanIdentifierSpan(view, part) {
			reject = true
		}
	})
	if status != 0 || reject || cur.Bits[0]&(1<<factPrototype) != 0 {
		return false
	}
	view = view[:cur.Bytes]
	vm := rm
	if projected != nil {
		vm = &cur.Mask
	}
	return meta.passesEncodedGuard(LocCookie, raw, view, rm, vm) && (!maskHas(vm, '.') || !hasTailExecExt(view))
}
