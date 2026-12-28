package secvec

import (
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A scalar with a new header is not an HTTP framing error. Keep the
// prefix, line break, header name and its non-empty value together on a
// single track. Never promote a break or a header-shaped substring alone.
func headerTransitionCandidate(c *ragel.ActionCtx) bool {
	if c.Track() == ragel.TrackBase64 || len(c.TrackBytes()) < 5 || len(c.TrackBytes()) > 512 {
		return false
	}
	m := &c.Stats().RawByteMask
	if c.Track() == ragel.TrackDecoded {
		m = &c.Stats().NormByteMask
	}
	return (m[0]&(1<<':') != 0 || m[1]&(1<<('H'-64)|1<<('h'-64)) != 0) &&
		(m[0]&(1<<'\n'|1<<'\r'|1<<'\v'|1<<'\f') != 0 || m[3]&(1<<(0xc2&63)|1<<(0xe2&63)) != 0)
}

func headerTransitionName(name []byte) bool {
	return headerTransitionNameMode(name, false)
}

func headerTransitionNameMode(name []byte, allowShortX bool) bool {
	if allowShortX && len(name) == 1 && (name[0] == 'X' || name[0] == 'x') {
		return true
	}
	if len(name) < 2 || len(name) > 48 || !isASCIIAlphaByte(name[0]) {
		return false
	}
	if len(name) >= 3 && name[0]|32 == 'x' && name[1] == '-' {
		dash := true
		for _, c := range name[2:] {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && (c != '-' || dash) {
				return false
			}
			dash = c == '-'
		}
		return !dash
	}
	for _, word := range [...]string{
		"set-cookie", "location", "refresh", "content-type", "content-length", "content-disposition",
		"transfer-encoding", "cache-control", "access-control-allow-origin", "content-security-policy",
		"host", "authorization", "proxy-authorization", "connection", "cookie", "server",
		"bcc", "cc", "to", "subject", "from", "referer", "user-agent", "accept-language",
		"injected-log", "injected", "header",
	} {
		if eqFoldASCII(name, word) {
			return true
		}
	}
	return false
}

func hasURLPrefix(b []byte) bool {
	if sliceHasPrefixASCII(b, "http://") || sliceHasPrefixASCII(b, "https://") {
		return true
	}
	limit := len(b)
	if limit > 32 {
		limit = 32
	}
	if eq := findByte(b[:limit], '='); eq >= 0 {
		rest := b[eq+1:]
		return sliceHasPrefixASCII(rest, "http://") || sliceHasPrefixASCII(rest, "https://")
	}
	return false
}

func validHeaderValueLine(val []byte) bool {
	for len(val) > 0 && (val[len(val)-1] == '\n' || val[len(val)-1] == '\r') {
		val = val[:len(val)-1]
	}
	for len(val) != 0 && (val[0] == ' ' || val[0] == '\t') {
		val = val[1:]
	}
	if len(val) == 0 || !utf8.Valid(val) {
		return false
	}
	for _, c := range val {
		if c < 32 && c != '\t' || c == 127 {
			return false
		}
	}
	return true
}

func quotedFilenameHeaderBreak(b []byte) bool {
	for i := 0; i+10 < len(b) && i < 96; i++ {
		if (b[i]|32) == 'f' && sliceHasPrefixASCII(b[i:], `filename="`) {
			q := i + 10
			for j := q; j < len(b) && j < 192; j++ {
				if b[j] == '"' {
					return false
				}
				if (b[j] == '\r' || b[j] == '\n') && j > q {
					nxt := j + 1
					if b[j] == '\r' && nxt < len(b) && b[nxt] == '\n' {
						nxt++
					}
					tail := b[nxt:]
					if len(tail) > 0 && tail[len(tail)-1] == '"' {
						tail = tail[:len(tail)-1]
					}
					if len(tail) == 0 {
						return false
					}
					for len(tail) > 0 {
						ln, rem, _ := takeOperand(tail, '\n')
						tail = rem
						name, val, ok := takeOperand(ln, ':')
						if !ok || !headerTransitionName(name) || !validHeaderValueLine(val) {
							return false
						}
					}
					return true
				}
			}
		}
	}
	return false
}

func headerTransition(b []byte) bool {
	if len(b) < 5 || len(b) > 512 {
		return false
	}
	if quotedFilenameHeaderBreak(b) {
		return true
	}
	rest, unusual, brkIdx, authFold, ok := afterHeaderBreakExt(b)
	if !ok {
		return false
	}
	if authFold {
		return true
	}
	for unusual && (operandStarts(rest, "\u0085") || operandStarts(rest, "\u2028") || operandStarts(rest, "\u2029")) {
		if operandStarts(rest, "\u0085") {
			rest = rest[2:]
		} else {
			rest = rest[3:]
		}
	}
	rs := rest
	for len(rs) > 0 && (rs[0] == '\r' || rs[0] == '\n') {
		rs = rs[1:]
	}
	if (operandStarts(rs, "HTTP/1.1 ") || operandStarts(rs, "HTTP/1.0 ")) && len(rs) >= 12 && rs[9] >= '1' && rs[9] <= '5' {
		return true
	}
	return validInjectedHeaderLines(rest, unusual && brkIdx > 0)
}

func validInjectedHeaderLines(rem []byte, allowShortX bool) bool {
	hdrs := 0
	var firstName []byte
	for len(rem) > 0 {
		var ln []byte
		nl := -1
		for i := 0; i < len(rem); i++ {
			if rem[i] == '\r' || rem[i] == '\n' {
				nl = i
				break
			}
		}
		if nl >= 0 {
			ln = rem[:nl]
			nxt := nl + 1
			if rem[nl] == '\r' && nxt < len(rem) && rem[nxt] == '\n' {
				nxt++
			}
			rem = rem[nxt:]
		} else {
			ln, rem = rem, nil
		}
		if len(ln) == 0 && len(rem) == 0 && hdrs > 0 {
			break
		}
		name, val, ok := takeOperand(ln, ':')
		if !ok || !headerTransitionNameMode(name, allowShortX) || !validHeaderValueLine(val) {
			return false
		}
		tName := skipHorizontalWS(name)
		if hdrs == 0 {
			firstName = tName
		} else if eqFoldASCII(tName, string(firstName)) && !isInjectedTrustOrResponseHeader(tName) {
			return false
		}
		hdrs++
		if hdrs > 3 {
			return false
		}
	}
	return hdrs >= 1
}

func isInjectedTrustOrResponseHeader(name []byte) bool {
	name = skipHorizontalWS(name)
	if sliceHasPrefixASCII(name, "x-forwarded-") || sliceHasPrefixASCII(name, "x-real-") || sliceHasPrefixASCII(name, "x-remote-") {
		return headerTransitionName(name)
	}
	for _, w := range [...]string{"forwarded", "set-cookie", "location", "refresh", "transfer-encoding", "content-length"} {
		if eqFoldASCII(name, w) {
			return true
		}
	}
	return false
}

func isMailTransitionHeader(name []byte) bool {
	name = skipHorizontalWS(name)
	for _, w := range [...]string{"to", "cc", "bcc", "from", "subject"} {
		if eqFoldASCII(name, w) {
			return true
		}
	}
	return false
}

func afterHeaderBreakExt(b []byte) (rest []byte, unusual bool, brkIdx int, authFold bool, ok bool) {
	header := uint8(0)
	isURL := hasURLPrefix(b)
	sawWideSpace := false
	for i := 0; i < len(b) && i <= 128; i++ {
		c := b[i]
		switch {
		case c == '\r' || c == '\n':
			brkIdx = i
			if header != 0 {
				if header == 1 {
					hname, hval, _ := takeOperand(b[:i], ':')
					nxt := i + 1
					if c == '\r' && nxt < len(b) && b[nxt] == '\n' {
						nxt++
					}
					if eqFoldASCII(hname, "authorization") || eqFoldASCII(hname, "proxy-authorization") {
						if nxt < len(b) && (b[nxt] == ' ' || b[nxt] == '\t') {
							folded := trimScalar(b[nxt:])
							if findByte(folded, ':') < 0 && len(folded) >= 4 && findByte(folded, '\n') < 0 && findByte(folded, '\r') < 0 {
								return nil, false, brkIdx, true, true
							}
							return folded, false, brkIdx, false, true
						}
						if c == '\r' && i+1 < len(b) && b[i+1] == '\n' && findByte(hval, '<') < 0 {
							if n2, _, has2 := takeOperand(b[nxt:], ':'); has2 && isInjectedTrustOrResponseHeader(n2) {
								return b[nxt:], false, brkIdx, false, true
							}
						}
					}
					if isMailTransitionHeader(hname) {
						if n2, v2, has2 := takeOperand(b[nxt:], ':'); has2 {
							n2t := trimScalar(n2)
							firstLine2, _, _ := takeOperand(v2, '\n')
							if eqFoldASCII(n2t, "bcc") || eqFoldASCII(n2t, "cc") ||
								(eqFoldASCII(n2t, "to") && findByte(firstLine2, ',') >= 0 && countByteInSlice(firstLine2, '@') >= 2) {
								return b[nxt:], false, brkIdx, false, true
							}
						}
					}
				}
				return nil, false, 0, false, false
			}
			if c == '\r' && i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			return b[i+1:], sawWideSpace, brkIdx, false, true
		case c == '\v' || c == '\f':
			if header == 2 {
				return nil, false, 0, false, false
			}
			return b[i+1:], true, i, false, true
		case c >= 0x80:
			switch {
			case operandStarts(b[i:], "\u0085"):
				return b[i+2:], true, i, false, true
			case operandStarts(b[i:], "\u2028"), operandStarts(b[i:], "\u2029"):
				return b[i+3:], true, i, false, true
			case operandStarts(b[i:], "\u3000"):
				sawWideSpace = true
				i += 2
				continue
			}
			return nil, false, 0, false, false
		case c == ':' && header == 0 && !isURL:
			if headerTransitionName(b[:i]) {
				header = 1
			} else if compactHeaderToken(b[:i]) {
				header = 2
			} else {
				return nil, false, 0, false, false
			}
		case header != 0:
			if c < ' ' && c != '\t' || c == 127 {
				return nil, false, 0, false, false
			}
		case !(sqlNameByte(c) || c == '-' || c == '.' || c == '~' || c == '/' || c == '@' || c == '=' || c == '+' || c == '?' || c == '&' || c == '%' || (isURL && c == ':')):
			return nil, false, 0, false, false
		}
	}
	return nil, false, 0, false, false
}

func compactHeaderToken(b []byte) bool {
	if len(b) < 1 || len(b) > 32 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

func headerTransitionTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	if sc.TrackHasFlag(ragel.TrackRaw, f.headerTransition) {
		return ragel.TrackRaw, true
	}
	return ragel.TrackDecoded, sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, f.headerTransition)
}

func headerTransitionTrackFacts(acts ragel.ActionFacts, st *ragel.StreamStats, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	if acts.Flag(ragel.TrackRaw, f.headerTransition) {
		return ragel.TrackRaw, true
	}
	return ragel.TrackDecoded, st.HasDecoded && acts.Flag(ragel.TrackDecoded, f.headerTransition)
}

func countByteInSlice(b []byte, target byte) int {
	n := 0
	for _, c := range b {
		if c == target {
			n++
		}
	}
	return n
}

// Group spellings by the alphabet required in the current view.
// Private JSON views may have no mask, so keep all groups eligible.
const lineLookup = "${logback:"

var encodedBreakSpecs = []miniMaskACPat{
	{0, "%0d"}, {0, "%0a"}, {0, "%250d"}, {0, "%250a"},
	{4, "\\u000d"}, {4, "\\u000a"}, {1, "\\r"}, {1, "\\n"},
	{2, "%1b"},
	{3, "%c2%85"}, {3, "%25c2%2585"}, {3, "%e2%80%a8"}, {3, "%e2%80%a9"},
}

var lineDictionary = func() []ragel.LiteralBit {
	spec := []ragel.LiteralBit{{Bit: factLineLookup, Text: lineLookup}}
	for _, p := range encodedBreakSpecs {
		spec = append(spec, ragel.LiteralBit{Bit: factLineBase + p.bit, Text: p.lit})
	}
	return spec
}()
var lineOnly = fieldplan.CompileFieldLiterals(lineDictionary)

const (
	linePercent uint64 = 1 << iota
	lineSlash
	lineEscape
	lineUnicode
	lineJSON
	lineLookupHit
	lineBreaks = linePercent | lineSlash | lineUnicode | lineJSON
)

type lineProjection struct {
	bits        uint64
	low         uint64
	high, slash bool
}

// The wire and normalized track share their stream's passive word and
// alphabet. Independent spellings without an alphabet collect both together.
func (f literalEvidence) projectLine(b []byte, m *[4]uint64) lineProjection {
	if len(b) == 0 {
		return lineProjection{}
	}
	var bits uint64
	if m == nil {
		var v ragel.LiteralView
		lineOnly.Observe(&v, b)
		bits, m = v.Bits[0], &v.Mask
	} else if f.known && f.size == len(b) {
		bits = f.bits
	} else if maskHas(m, '%') || maskHas(m, '\\') || maskHas(m, '$') && maskHas(m, ':') {
		bits, _ = lineOnly.MatchesMasked(b, m)
	}
	return lineProjection{
		bits: bits >> factLineBase & (lineLookupHit | lineEscape | lineBreaks),
		low:  m[0], high: m[2]|m[3] != 0, slash: maskHas(m, '\\'),
	}
}

func (v lineProjection) hasBreak() bool { return v.low&(1<<'\r'|1<<'\n') != 0 }

func encodedLineFacts(b []byte, m *[4]uint64) uint64 {
	return literalEvidence{}.lineFacts(b, m)
}
func (f literalEvidence) lineFacts(b []byte, m *[4]uint64) uint64 {
	return f.projectLine(b, m).bits &^ lineLookupHit
}

// encodedCRLFScalarProof detects multi-encoded CRLF header/HTML splitting,
// Logback JNDI-style lookups, non-SGR terminal escapes, fullwidth CRLF,
// newline parameter forging, and 2nd-line log entry forging.
func encodedCRLFScalarProof(raw, dec []byte, isJSONStr bool) scalarProof {
	return encodedCRLFTracks(raw, dec, isJSONStr, nil, nil)
}

func encodedCRLFTracks(raw, dec []byte, isJSONStr bool, rm, dm *[4]uint64) scalarProof {
	return encodedCRLFWithJSON(raw, dec, isJSONStr, rm, dm, nil)
}

// jsonView is supplied only for a completed, case-preserving JSON
// projection. A generic decoded track may contain other transforms.
func encodedCRLFWithJSON(raw, dec []byte, isJSONStr bool, rm, dm *[4]uint64, jsonView []byte) scalarProof {
	return (*fieldProjections)(nil).checkLineViews(raw, dec, isJSONStr, rm, dm, jsonView, literalEvidence{}, literalEvidence{})
}

func (views *fieldProjections) streamedLineProof(sc *ragel.Scratch, raw, dec []byte, isJSONStr bool) scalarProof {
	st := &sc.Stats
	r := trackLiterals(sc, ragel.TrackRaw, len(raw))
	var d literalEvidence
	if len(dec) > 0 {
		d = trackLiterals(sc, ragel.TrackDecoded, len(dec))
	}
	if len(raw) <= 1536 && maskHas(&st.RawByteMask, '\\') {
		views.bindJSON(raw)
	}
	return views.checkLineViews(raw, dec, isJSONStr, &st.RawByteMask, &st.NormByteMask, nil, r, d)
}

func (views *fieldProjections) checkLineViews(raw, dec []byte, isJSONStr bool, rm, dm *[4]uint64, jsonView []byte, r, d literalEvidence) scalarProof {
	if len(raw) < 6 || len(raw) > 1536 {
		return scalarProof{}
	}
	wire, norm := r.projectLine(raw, rm), d.projectLine(dec, dm)
	rawFacts, decFacts := wire.bits, norm.bits
	if (rawFacts|decFacts)&lineLookupHit != 0 {
		return scalarProof{ClassCRLF, "logback_lookup"}
	}
	if (rawFacts|decFacts)&lineEscape != 0 {
		src := raw
		if decFacts&lineEscape != 0 {
			src = dec
		}
		if nonSGRTerminalEscape(src) {
			return scalarProof{ClassCRLF, "terminal_escape"}
		}
	}
	if len(raw) <= 512 && wire.high {
		if p := fullwidthOrUnicodeCRLF(raw); p.family != "" {
			return p
		}
	}
	if len(dec) <= 512 && norm.high {
		if p := fullwidthOrUnicodeCRLF(dec); p.family != "" {
			return p
		}
	}
	if !wire.hasBreak() && (rawFacts|decFacts)&lineBreaks == 0 {
		return scalarProof{}
	}
	view := raw
	var buf1, buf2 [1536]byte
	if wire.slash && (isJSONStr || rawFacts&lineJSON != 0) {
		if jsonView != nil {
			view = jsonView
		} else if v, ok := views.readJSON(raw, buf1[:0], false); ok {
			view = v
		}
	} else if wire.low&(1<<'%') != 0 {
		if v, ok := views.text(raw, nil, nil, !isJSONStr, buf1[:0]); ok {
			view = v
		} else if norm.hasBreak() || decFacts&lineBreaks != 0 {
			view = dec
		}
	} else if norm.hasBreak() {
		view = dec
	}

	// Only a new spelling needs a fresh projection. Both committed
	// tracks have already passed their wide-character checks above.
	current, independent := wire, false
	if len(view) > 0 && len(view) == len(dec) && &view[0] == &dec[0] {
		current = norm
	} else if len(view) != len(raw) || &view[0] != &raw[0] {
		current, independent = literalEvidence{}.projectLine(view, nil), true
	}
	for round := 0; round < 2 && current.bits&(linePercent|lineUnicode) != 0; round++ {
		dst := buf2[:0]
		if round == 1 {
			dst = buf1[:0]
		}
		v, ok := singlePercentDecodeUTF8(view, false, dst)
		if !ok || len(v) >= len(view) {
			break
		}
		view, independent = v, true
		current = literalEvidence{}.projectLine(view, nil)
	}
	if independent && len(view) <= 512 && current.high {
		if p := fullwidthOrUnicodeCRLF(view); p.family != "" {
			return p
		}
	}
	return inspectDecodedCRLFView(view)
}

func hasHighByte(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return true
		}
	}
	return false
}

func nonSGRTerminalEscape(src []byte) bool {
	if len(src) > 512 {
		return false
	}
	var out [512]byte
	n := 0
	for i := 0; i < len(src) && n < len(out); i++ {
		if src[i] == '%' && i+2 < len(src) && isHexChar(src[i+1]) && isHexChar(src[i+2]) {
			out[n] = (decodeHexNibble(src[i+1]) << 4) | decodeHexNibble(src[i+2])
			n++
			i += 2
			continue
		}
		out[n] = src[i]
		n++
	}
	b := out[:n]
	for i := 0; i+2 < len(b); i++ {
		if b[i] != 0x1b {
			continue
		}
		if b[i+1] == '[' {
			if i+3 < len(b) && b[i+2] == '2' && b[i+3] == 'J' || b[i+2] == 'H' {
				return true
			}
		} else if b[i+1] == ']' && b[i+2] == '0' && i+4 < len(b) && b[i+3] == ';' {
			if findByte(b[i+4:], 0x07) >= 0 {
				return true
			}
		}
	}
	return false
}

func fullwidthOrUnicodeCRLF(b []byte) scalarProof {
	// Literal fullwidth "\r\n": ＼ｒ＼ｎ
	if containsFoldSlice(b, "\xef\xbc\xbc\xef\xbd\x92\xef\xbc\xbc\xef\xbd\x8e") {
		return scalarProof{ClassCRLF, "fullwidth_crlf"}
	}
	isReqLogLine := sliceHasPrefixASCII(b, "get /log?") || sliceHasPrefixASCII(b, "post /log?")
	for i := 0; i < len(b); i++ {
		var tail []byte
		switch {
		case operandStarts(b[i:], "\u0085"):
			tail = b[i+2:]
		case operandStarts(b[i:], "\u2028"), operandStarts(b[i:], "\u2029"):
			tail = b[i+3:]
		}
		if len(tail) > 4 {
			hasKVPrefix := false
			if eq := findByte(b[:i], '='); eq > 0 && eq < i-1 && isSimpleParamKey(b[:eq]) {
				hasKVPrefix = true
			}
			if (isReqLogLine || hasKVPrefix) &&
				(sliceHasPrefixASCII(tail, "info ") || sliceHasPrefixASCII(tail, "warn ") ||
					sliceHasPrefixASCII(tail, "error ") || looksLikeForgedLogEntry(tail) ||
					(hasKVPrefix && len(tail) >= 6 && isASCIIAlphaByte(tail[0]) && findByte(tail, ' ') > 0)) {
				return scalarProof{ClassCRLF, "unicode_log_separator"}
			}
		}
	}
	// Fullwidth colon header boundary: e.g. "next： X-Test: 1", "q=1：：Set-Cookie: c=3", "a：X：1"
	for i := 1; i+3 < len(b) && i <= 24; i++ {
		if operandStarts(b[i:], "\xef\xbc\x9a") {
			okPrefix := true
			for _, c := range b[:i] {
				if !sqlNameByte(c) && c != '-' && c != '=' {
					okPrefix = false
					break
				}
			}
			if okPrefix {
				rest := skipHorizontalWS(b[i+3:])
				if operandStarts(rest, "\xef\xbc\x9a") {
					rest = skipHorizontalWS(rest[3:])
				}
				if name, val, has := takeOperand(rest, ':'); has && headerTransitionNameMode(name, true) && validHeaderValueLine(val) {
					return scalarProof{ClassCRLF, "fullwidth_header_transition"}
				}
				// Fullwidth second colon: <name>：<val>
				for j := 1; j+3 <= len(rest) && j <= 48; j++ {
					if operandStarts(rest[j:], "\xef\xbc\x9a") {
						if headerTransitionNameMode(rest[:j], true) && validHeaderValueLine(rest[j+3:]) {
							return scalarProof{ClassCRLF, "fullwidth_header_transition"}
						}
						break
					}
				}
			}
			break
		}
	}
	// Fold fullwidth ASCII (including fullwidth control-hex escapes ％０－ / ％０＊ -> %0d / %0a)
	var wbuf [maxNumericView]byte
	if wn := foldFullwidthCRLFBytes(b, wbuf[:0]); len(wn) > 0 {
		if headerTransition(wn) {
			return scalarProof{ClassCRLF, "fullwidth_header_transition"}
		}
		if findByte(wn, '%') >= 0 {
			var dbuf [maxNumericView]byte
			if dec, ok := singlePercentDecodeUTF8(wn, false, dbuf[:0]); ok {
				if headerTransition(dec) || inspectDecodedCRLFView(dec).family != "" {
					return scalarProof{ClassCRLF, "fullwidth_header_transition"}
				}
			}
		}
	}
	var fbuf [maxNumericView]byte
	if n := foldScalarSyntax(b, &fbuf, false); n > 0 {
		fb := fbuf[:n]
		if headerTransition(fb) {
			return scalarProof{ClassCRLF, "fullwidth_header_transition"}
		}
		if findByte(fb, '%') >= 0 {
			var dbuf [maxNumericView]byte
			if dec, ok := singlePercentDecodeUTF8(fb, false, dbuf[:0]); ok {
				if headerTransition(dec) || inspectDecodedCRLFView(dec).family != "" {
					return scalarProof{ClassCRLF, "fullwidth_header_transition"}
				}
			}
		}
	}
	return scalarProof{}
}

func foldFullwidthCRLFBytes(b, dst []byte) []byte {
	changed := false
	for i := 0; i < len(b); {
		// Fullwidth percent + fullwidth '0' + fullwidth control offset (U+FF00+0x0D = EF BC 8D, U+FF00+0x0A = EF BC 8A)
		if i+9 <= len(b) && b[i] == 0xef && b[i+1] == 0xbc && b[i+2] == 0x85 &&
			b[i+3] == 0xef && b[i+4] == 0xbc && b[i+5] == 0x90 &&
			b[i+6] == 0xef && b[i+7] == 0xbc && (b[i+8] == 0x8d || b[i+8] == 0x8a) {
			if len(dst)+3 > cap(dst) {
				return nil
			}
			hexCh := byte('d')
			if b[i+8] == 0x8a {
				hexCh = 'a'
			}
			dst = append(dst, '%', '0', hexCh)
			changed = true
			i += 9
			continue
		}
		// General U+FF01..U+FF5E fullwidth ASCII -> 0x21..0x7E
		if i+3 <= len(b) && b[i] == 0xef && (b[i+1] == 0xbc || b[i+1] == 0xbd) {
			var ch byte
			if b[i+1] == 0xbc && b[i+2] >= 0x81 && b[i+2] <= 0xbf {
				ch = (b[i+2] - 0x81) + 0x21
			} else if b[i+1] == 0xbd && b[i+2] >= 0x80 && b[i+2] <= 0x9e {
				ch = (b[i+2] - 0x80) + 0x60
			}
			if ch != 0 {
				if len(dst)+1 > cap(dst) {
					return nil
				}
				dst = append(dst, ch)
				changed = true
				i += 3
				continue
			}
		}
		if len(dst)+1 > cap(dst) {
			return nil
		}
		dst = append(dst, b[i])
		i++
	}
	if !changed {
		return nil
	}
	return dst
}

func inspectDecodedCRLFView(b []byte) scalarProof {
	if len(b) < 6 || len(b) > 1024 {
		return scalarProof{}
	}
	brk := -1
	for i := 0; i < len(b); i++ {
		if b[i] == '\r' || b[i] == '\n' {
			brk = i
			break
		}
	}
	if brk <= 0 || brk > 160 {
		return scalarProof{}
	}
	prefix := b[:brk]
	// Angle-bracketed mail recipients (<addr>%0D%0aCc: <addr>) are owned by payload_line_binding.go.
	// Multipart Content-Disposition slices ("upload";\r\nContent-Type: ...) are not CRLF splits.
	if prefix[0] == '<' || prefix[0] == '"' || sliceHasPrefixASCII(prefix, "--") || containsFoldSlice(b, "content-disposition:") {
		return scalarProof{}
	}
	// Skip full HTTP request records whose first line ends in HTTP/1.x or HTTP/2
	if sliceHasSuffixASCII(prefix, " http/1.1") || sliceHasSuffixASCII(prefix, " http/1.0") ||
		sliceHasSuffixASCII(prefix, " http/2") || sliceHasSuffixASCII(prefix, " http/2.0") {
		return scalarProof{}
	}
	rest := b[brk+1:]
	if b[brk] == '\r' && len(rest) > 0 && rest[0] == '\n' {
		rest = rest[1:]
	}
	for operandStarts(rest, "\u0085") || operandStarts(rest, "\u2028") || operandStarts(rest, "\u2029") {
		if operandStarts(rest, "\u0085") {
			rest = rest[2:]
		} else {
			rest = rest[3:]
		}
	}
	if len(rest) == 0 {
		return scalarProof{}
	}
	// Strip trailing " HTTP/1.x..." if an unencoded query break split an outer request line
	if idx := findHTTPVersionTail(rest); idx > 0 {
		rest = rest[:idx]
	}

	prefixClean := true
	isURL := hasURLPrefix(prefix)
	for _, c := range prefix {
		if c < 33 || c > 126 || (!isURL && c == ':') {
			prefixClean = false
			break
		}
	}

	// 1. Double-CRLF HTML body splitting: foo\r\n\r\n<!DOCTYPE html>... or <html>...
	if prefixClean && !isURL && (rest[0] == '\r' || rest[0] == '\n') && len(b) <= 320 {
		body := rest
		for len(body) > 0 && (body[0] == '\r' || body[0] == '\n' || body[0] == ' ' || body[0] == '\t') {
			body = body[1:]
		}
		if sliceHasPrefixASCII(body, "<!doctype html>") || sliceHasPrefixASCII(body, "<html>") || sliceHasPrefixASCII(body, "<body>") {
			return scalarProof{ClassCRLF, "html_response_split"}
		}
	}

	// 2. 1..3 injected headers (allowing leading SP/HTAB after encoded CRLF)
	if prefixClean {
		rem := rest
		hdrs := 0
		allHdrs := true
		for len(rem) > 0 {
			var ln []byte
			nl := -1
			for i := 0; i < len(rem); i++ {
				if rem[i] == '\r' || rem[i] == '\n' {
					nl = i
					break
				}
			}
			if nl >= 0 {
				ln = rem[:nl]
				nxt := nl + 1
				if rem[nl] == '\r' && nxt < len(rem) && rem[nxt] == '\n' {
					nxt++
				}
				rem = rem[nxt:]
			} else {
				ln, rem = rem, nil
			}
			ln = skipHorizontalWS(ln)
			if len(ln) == 0 {
				if len(rem) == 0 && hdrs > 0 {
					break
				}
				allHdrs = false
				break
			}
			hn, hv, ok := takeOperand(ln, ':')
			if !ok || !headerTransitionNameMode(hn, true) || !validHeaderValueLine(hv) {
				allHdrs = false
				break
			}
			hdrs++
			if hdrs > 3 {
				allHdrs = false
				break
			}
		}
		if allHdrs && hdrs >= 1 {
			return scalarProof{ClassCRLF, "encoded_header_transition"}
		}
	}

	// 3. Two-line parameter / JSON-log / log-entry forging
	if findByte(rest, '\n') >= 0 || findByte(rest, '\r') >= 0 {
		trimmedRest := trimScalar(rest)
		if findByte(trimmedRest, '\n') >= 0 || findByte(trimmedRest, '\r') >= 0 {
			return scalarProof{}
		}
		rest = trimmedRest
	}
	if k1, _, hasEq := takeOperand(prefix, '='); hasEq && isSimpleParamKey(k1) {
		r2 := rest
		hadAmp := false
		if len(r2) > 0 && r2[0] == '&' {
			hadAmp = true
			r2 = r2[1:]
		}
		if k2, v2, hasEq2 := takeOperand(r2, '='); hasEq2 && isSimpleParamKey(k2) {
			if (hadAmp && eqFoldASCII(k1, string(k2))) || eqFoldASCII(k1, string(k2)) ||
				(eqFoldASCII(k2, "admin") && (eqFoldASCII(v2, "true") || string(v2) == "1")) ||
				(eqFoldASCII(k2, "role") && eqFoldASCII(v2, "admin")) {
				return scalarProof{ClassCRLF, "newline_param_forging"}
			}
		}
		if len(r2) > 10 && r2[0] == '{' && r2[len(r2)-1] == '}' && containsFoldSlice(r2, `"event":`) {
			return scalarProof{ClassCRLF, "newline_json_log_forging"}
		}
	}
	if looksLikeForgedLogEntry(rest) && (!looksLikeLogLine(prefix) || hasLogPrincipalEscalation(prefix, rest)) {
		return scalarProof{ClassCRLF, "forged_log_entry"}
	}
	return scalarProof{}
}

func findHTTPVersionTail(b []byte) int {
	for i := 0; i+9 <= len(b); i++ {
		if b[i] == ' ' && operandStarts(b[i+1:], "HTTP/1.") {
			return i
		}
	}
	return -1
}

func isSimpleParamKey(b []byte) bool {
	if len(b) == 0 || len(b) > 32 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !sqlNameByte(c) && c != '-' {
			return false
		}
	}
	return true
}

func looksLikeLogLine(b []byte) bool {
	b = trimScalar(b)
	if len(b) >= 10 && jsonDigit(b[0]) && jsonDigit(b[1]) && jsonDigit(b[2]) && jsonDigit(b[3]) && b[4] == '-' {
		return true
	}
	return len(b) > 0 && b[0] == '[' || sliceHasPrefixASCII(b, "level=") ||
		sliceHasPrefixASCII(b, "info ") || sliceHasPrefixASCII(b, "warn ") || sliceHasPrefixASCII(b, "error ")
}

func hasLogPrincipalEscalation(line1, line2 []byte) bool {
	// Two consecutive structured log lines inside one scalar where the injected
	// second record introduces an audit/authentication event under a distinct root/admin principal.
	return (containsFoldSlice(line2, "event=login_success") || containsFoldSlice(line2, " audit ")) &&
		((containsFoldSlice(line2, "user=root") && !containsFoldSlice(line1, "user=root")) ||
			(containsFoldSlice(line2, "user=admin") && !containsFoldSlice(line1, "user=admin")))
}

func hasStructuredKeyValueAttr(b []byte) bool {
	for i := 1; i+1 < len(b); i++ {
		if b[i] == '=' && sqlNameByte(b[i-1]) && (sqlNameByte(b[i+1]) || b[i+1] == '"' || b[i+1] == '\'') {
			// Ensure preceded by whitespace boundary + identifier key
			k := i - 1
			for k > 0 && (sqlNameByte(b[k-1]) || b[k-1] == '-') {
				k--
			}
			if (k == 0 || b[k-1] == ' ' || b[k-1] == '\t') && isASCIIAlphaByte(b[k]) {
				return true
			}
		}
	}
	return false
}

func looksLikeCommonLogRecord(b []byte) bool {
	// NCSA Common Log Format: <IPv4> - <ident> [<date>] [" ]<METHOD> <target>... <3-digit-status>
	i := 0
	dots := 0
	for i < len(b) && (jsonDigit(b[i]) || b[i] == '.') {
		if b[i] == '.' {
			dots++
		}
		i++
	}
	if dots != 3 || i < 7 || i+12 >= len(b) || !operandStarts(b[i:], " - ") {
		return false
	}
	lb := findByte(b[i:], '[')
	rb := findByte(b[i:], ']')
	if lb < 0 || rb <= lb+6 {
		return false
	}
	tail := skipHorizontalWS(b[i+rb+1:])
	if len(tail) > 0 && tail[0] == '"' {
		tail = tail[1:]
	}
	if !(sliceHasPrefixASCII(tail, "get /") || sliceHasPrefixASCII(tail, "post /") ||
		sliceHasPrefixASCII(tail, "put /") || sliceHasPrefixASCII(tail, "delete /")) {
		return false
	}
	// Require trailing 3-digit HTTP status token
	end := trimScalar(tail)
	return len(end) >= 4 && end[len(end)-4] == ' ' && end[len(end)-3] >= '1' && end[len(end)-3] <= '5' &&
		jsonDigit(end[len(end)-2]) && jsonDigit(end[len(end)-1])
}

func looksLikeForgedLogEntry(b []byte) bool {
	b = skipHorizontalWS(b)
	if len(b) < 8 || findByte(b, '\n') >= 0 || findByte(b, '\r') >= 0 {
		return false
	}
	// 1. Bracketed severity record: [ERROR] <msg>, [WARN] <msg>, [INFO] <msg>, [AUDIT] <msg>, [CRITICAL] <msg>
	if b[0] == '[' {
		for _, sev := range [...]string{"[error] ", "[warn] ", "[warning] ", "[info] ", "[critical] ", "[fatal] ", "[audit] ", "[security] "} {
			if sliceHasPrefixASCII(b, sev) {
				msg := skipHorizontalWS(b[len(sev):])
				if len(msg) >= 3 && isASCIIAlphaByte(msg[0]) {
					return true
				}
			}
		}
	}
	// 2. RFC 5424 / RFC 3164 Syslog PRI header: <digits>...
	if b[0] == '<' && jsonDigit(b[1]) {
		if gt := findByte(b[:min(len(b), 6)], '>'); gt > 1 {
			after := skipHorizontalWS(b[gt+1:])
			if len(after) >= 6 && (jsonDigit(after[0]) || isASCIIAlphaByte(after[0])) {
				return true
			}
		}
	}
	// 3. NCSA / Apache Common Log Format record
	if looksLikeCommonLogRecord(b) {
		return true
	}
	// 4. Structured severity or uppercase event key=value log record
	if sliceHasPrefixASCII(b, "info ") || sliceHasPrefixASCII(b, "warn ") || sliceHasPrefixASCII(b, "warning ") ||
		sliceHasPrefixASCII(b, "error ") || sliceHasPrefixASCII(b, "audit ") || sliceHasPrefixASCII(b, "critical ") {
		if hasStructuredKeyValueAttr(b) || containsFoldSlice(b, "login success") || containsFoldSlice(b, "logged in") {
			return true
		}
	}
	if sliceHasPrefixASCII(b, "event=") || sliceHasPrefixASCII(b, "audit_event=") || sliceHasPrefixASCII(b, "action=") {
		if sp := findByte(b, ' '); sp > 6 && hasStructuredKeyValueAttr(b[sp+1:]) {
			return true
		}
	}
	// 5. ISO-8601 date/timestamp log record (YYYY-MM-DD ...)
	if len(b) >= 18 && jsonDigit(b[0]) && jsonDigit(b[1]) && jsonDigit(b[2]) && jsonDigit(b[3]) &&
		b[4] == '-' && jsonDigit(b[5]) && jsonDigit(b[6]) && b[7] == '-' && jsonDigit(b[8]) && jsonDigit(b[9]) &&
		(b[10] == ' ' || b[10] == 'T') {
		hasSev := containsFoldSlice(b, " info ") || containsFoldSlice(b, " warn ") || containsFoldSlice(b, " error ") ||
			containsFoldSlice(b, " crit ") || containsFoldSlice(b, " audit ")
		hasTime := len(b) >= 19 && jsonDigit(b[11]) && jsonDigit(b[12]) && b[13] == ':' && jsonDigit(b[14]) && jsonDigit(b[15]) && b[16] == ':'
		if (hasTime && hasSev && len(skipHorizontalWS(b[19:])) >= 6) ||
			((hasSev || hasTime) && (hasStructuredKeyValueAttr(b[11:]) ||
				containsFoldSlice(b, "logged in") || containsFoldSlice(b, "login success") || containsFoldSlice(b, "authenticated"))) {
			return true
		}
	}
	return false
}
