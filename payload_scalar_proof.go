package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// A complete scalar proof is independent of the pooled vector. Both
// transports consult the same lexical grammar while the scan is live.
// Never pool tokens, operands or source ranges from different tracks.
type scalarProof struct {
	family, chain string
}

func destinationTrack(raw []byte, sc *ragel.Scratch, use destinationUse, origin []byte, urlCarrier bool) (scalarProof, ragel.TrackKind) {
	var norm []byte
	if sc.Stats.HasDecoded {
		norm = sc.NormBytes()
	}
	return destinationTrackStats(raw, &sc.Stats, norm, use, origin, urlCarrier)
}

func destinationTrackStats(raw []byte, st *ragel.StreamStats, norm []byte, use destinationUse, origin []byte, urlCarrier bool) (scalarProof, ragel.TrackKind) {
	return destinationWithViews(raw, st, norm, use, origin, urlCarrier, nil)
}
func destinationWithViews(raw []byte, st *ragel.StreamStats, norm []byte, use destinationUse, origin []byte, urlCarrier bool, views *fieldProjections) (scalarProof, ragel.TrackKind) {
	if len(raw) < 6 || len(raw) > maxProofBytes*3 || st.HasFences {
		return scalarProof{}, ragel.TrackRaw
	}
	if st.NullBytes != 0 {
		if st.Freq[0] == 0 && len(raw) <= 256 && nulEncodedNavigation(raw) {
			return scalarProof{ClassOpenRedirect, "scheme_boundary"}, ragel.TrackDecoded
		}
		if st.Freq[0] == 0 && len(raw) <= 3*maxNumericView &&
			(sliceHasPrefixASCII(raw, "%ff%fe") || sliceHasPrefixASCII(raw, "%fe%ff") || sliceHasPrefixASCII(raw, "%25ff%25fe") || sliceHasPrefixASCII(raw, "%25fe%25ff")) {
			if p := percentNavigationView(raw, urlCarrier, use, origin, views, st); p.family != "" {
				tr := ragel.TrackRaw
				if urlCarrier {
					tr = ragel.TrackDecoded
				}
				return p, tr
			}
		}
		return scalarProof{}, ragel.TrackRaw
	}
	const syntax = 1<<':' | 1<<'/'
	if st.RawByteMask[0]&syntax != 0 || st.Backslashes != 0 || st.HighBytes != 0 {
		if p := views.reference(false).proof(raw, use, origin); p.family != "" {
			return p, ragel.TrackRaw
		}
	}
	if st.HasDecoded && st.NormLen > 0 && len(norm) > 0 &&
		(st.NormByteMask[0]&syntax != 0 || st.NormByteMask[1]&(1<<('\\'-64)) != 0 || st.Backslashes != 0 || st.NormHighBytes != 0) &&
		(st.URLEncBytes > 0 || st.HexUniEsc > 0 || st.HighBytes > 0) && st.NestedLayers <= 2 {
		if p := views.reference(true).proof(norm, use, origin); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.HighBytes != 0 || raw[0] == '\\' {
		if p := concealedEndpoint(raw); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.HasDecoded && st.NormLen >= 6 && len(norm) >= 6 && st.NestedLayers <= 2 && (norm[0] == '\\' || st.NormHighBytes != 0) {
		if p := concealedEndpoint(norm); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	if st.URLEncBytes != 0 || maskHas(&st.RawByteMask, '%') {
		const upperLetters = (uint64(1)<<26 - 1) << ('A' - 64)
		hasUpper := st.RawByteMask[1]&upperLetters != 0
		if st.SingleLayerURL && st.BytesTotal == len(raw) {
			hasUpper = st.URLDecodedUpper
		}
		// A carrier would have to expose another percent layer or mixed-case
		// scheme obfuscation. A non-carrier can instead expose a delimiter.
		if !plainURLLayer(raw, st) || hasUpper || !urlCarrier &&
			(st.NormByteMask[0]&syntax != 0 || maskHas(&st.NormByteMask, '\\')) {
			if p := percentNavigationView(raw, urlCarrier, use, origin, views, st); p.family != "" {
				return p, ragel.TrackDecoded
			}
		}
	}
	if st.URLEncBytes != 0 && st.HighBytes == 0 && len(raw) <= 3*maxNumericView &&
		(st.NormHighBytes != 0 || st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 || st.NestedLayers == 2) {
		var buf [3 * maxNumericView]byte
		if view, ok := views.text(raw, st, nil, false, buf[:0]); ok && len(view) >= 8 {
			if p := destinationProof(view, use, origin); p.family != "" {
				return p, ragel.TrackDecoded
			}
			if p := concealedEndpoint(view); p.family != "" {
				return p, ragel.TrackDecoded
			}
		}
	}
	return scalarProof{}, ragel.TrackRaw
}

const maxProofBytes = 2048

// A product can share a prefix with a protocol or an independent
// lexical cue. Keep all accepting prefixes on the same view. Only the
// slash production needs a following byte, which need not be ASCII.
const (
	scalarSlash uint64 = 1 << iota
	scalarScheme
	scalarArchive
	scalarEncoded
	scalarVersion
	scalarBrowser
	scalarIsProduct = scalarSlash | scalarScheme
)

var scalarHeads = fieldplan.CompileWireForms(
	"[a-zA-Z][a-zA-Z0-9_$]{0,15}/",
	"[a-zA-Z][a-zA-Z0-9_$]{1,15}:/",
	"(?i:phar://)",
	"(?i:eyj)",
	"(?i:http/)",
	"[ \t-\r]*(?i:new[ \t-\r]|javascript:|vbscript:)",
)

func scalarHead(b []byte) uint64 {
	bits, end := scalarHeads.PrefixClasses(b)
	if bits&scalarSlash != 0 && (end == len(b) || b[end] == '*' || b[end] == '/') {
		bits &^= scalarSlash
	}
	return bits
}

func scalarProduct(b []byte) bool {
	return len(b) >= 3 && isASCIIAlphaByte(b[0]) && scalarHead(b)&scalarIsProduct != 0
}

func scalarGenericProduct(b []byte) bool {
	if len(b) < 3 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	head := scalarHead(b)
	return head&scalarIsProduct != 0 && head&scalarArchive == 0
}

func (facts literalEvidence) scalarCue(b []byte, m *[4]uint64) bool {
	if len(b) >= 10 && len(b) <= 160 && m[0]&(1<<'.') != 0 &&
		(m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || m[2]&(1<<(0x85&63)) != 0 || m[3]&(1<<(0xe2&63)) != 0) {
		return true
	}
	if directoryCue(m[0]) || m[0]&((1<<')')|(1<<'*')|(1<<'=')) == (1<<')')|(1<<'*')|(1<<'=') ||
		(len(b) >= 4 && len(b) <= maxProofBytes && m[1]&(1<<('\\'&63)) != 0 && (m[0]&(1<<'*'|1<<'='|1<<' ') != 0 || b[0] == '\\')) {
		return true
	}
	if len(b) >= 10 && len(b) <= 512 && b[0] == '\\' && b[len(b)-1] == '}' {
		return true
	}
	if len(b) >= 6 && len(b) <= 512 && m[0]&(1<<' '|1<<'\t') != 0 &&
		(m[0]&(1<<'>'|1<<';'|1<<'\''|1<<'"') != 0 || m[1]&(1<<('^'&63)|1<<('|'&63)) != 0 ||
			(b[2] == ' ' || b[2] == '\t') && (string(b[:2]) == "mv" || string(b[:2]) == "cp" || string(b[:2]) == "dd")) {
		return true
	}
	if len(b) >= 8 && len(b) <= 16384 && (b[0] == '{' || b[0] == '[' || operandStarts(b, "\xef\xbb\xbf{")) &&
		(m[0]&(1<<':'|1<<'"') == 1<<':'|1<<'"' || b[0] == '[' && m[1]&(1<<('['&63)) != 0 || b[0] == '{' && m[0]&(1<<':'|1<<'\'') == 1<<':'|1<<'\'') {
		return true
	}
	if len(b) >= 12 && len(b) <= maxProofBytes && (m[0]&(1<<'\n') != 0 || m[1]&(1<<(0x60&63)) != 0 && m[0]&(1<<'=') != 0) {
		return true
	}
	if len(b) >= 7 && len(b) <= 512 && b[0] == '-' && m[0]&(1<<' '|1<<'\t'|1<<'=') != 0 {
		return true
	}
	if len(b) >= 8 && len(b) <= 512 && m[1]&(1<<('^'&63)) != 0 && (m[1]&(1<<('|'&63)) != 0 || m[0]&(1<<'/') != 0) {
		return true
	}
	if len(b) >= 12 && len(b) <= 8192 && m[1]&(1<<('|'&63)) != 0 {
		return true
	}
	if len(b) >= 4 && len(b) <= maxNumericView && m[0]&(1<<'\''|1<<'"') != 0 &&
		(len(b) <= 64 || m[0]&(1<<'>'|1<<'?'|1<<'('|1<<'=') != 0 || b[0] == 'e' || b[0] == 'E' || b[0] == 's' || b[0] == 'S') {
		return true
	}
	if len(b) >= 10 && len(b) <= 256 && ((b[0] == '_' && m[0]&(1<<'?') != 0) || (b[0] == '*' && m[0]&(1<<'$') != 0) || ((b[0]|32) == 'e' && m[0]&(1<<' ') != 0)) {
		return true
	}
	if len(b) >= 4 && len(b) <= 512 && m[0]&(1<<'\n'|1<<'\r') == 0 &&
		(m[0]&(1<<'.'|1<<':') != 0 || m[3] != 0) &&
		(m[0]&(1<<' '|1<<'\t') == 0 || b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '.') {
		return true
	}
	if len(b) >= 30 && len(b) <= maxProofBytes && b[0] == 'P' && b[1] == 'K' && b[2] == 3 && b[3] == 4 {
		return true
	}
	if len(b) >= 3 && len(b) <= 512 && m[0]&(1<<'\n'|1<<'\r'|1<<' '|1<<'\t') == 0 &&
		(m[0]&(1<<'/'|1<<';'|1<<'%') != 0 || m[1]&(1<<('\\'&63)|1<<('~'&63)) != 0 || len(b) <= 4 && b[0] >= 'A' && b[0] <= 'Z') {
		return true
	}
	if len(b) >= 24 && len(b) <= maxProofBytes && b[0] == '0' && (b[1]|32) == 'x' && m[0]&(1<<' ') != 0 {
		return true
	}
	if len(b) >= 10 && len(b) <= 160 && m[0]&(1<<'\t') != 0 && m[0]&(1<<' ') == 0 && m[0]&(1<<'-') != 0 && m[0]&(1<<'.') != 0 {
		return true
	}
	if len(b) >= 12 && len(b) <= maxProofBytes && m[0]&(1<<' '|1<<'\t') != 0 &&
		m[0]&(1<<'/'|1<<'+'|1<<':'|1<<'='|1<<'.'|1<<'(') != 0 {
		switch asciiLowerLUT[b[0]] {
		case 'a', 's', 'f', 'o', 'p', 'r', 'c', 'e', 'd', '.', 'g', 'm', 'x', '0', 'l':
			return true
		}
	}
	if len(b) >= 6 && len(b) <= maxProofBytes && m[1]&(1<<(0x60&63)) != 0 && m[0]&(1<<'$'|1<<'#') != 0 {
		return true
	}
	var head uint64
	if len(b) >= 3 && (m[0]&(1<<'/'|1<<':'|1<<'%'|1<<'(') != 0) &&
		(isASCIIAlphaByte(b[0]) || trimWSLUT[b[0]] && len(b) <= maxProofBytes && maskHas(m, '(')) {
		head = scalarHead(b)
	}
	if len(b) >= 5 && len(b) <= maxProofBytes &&
		(m[0]&(1<<'&'|1<<';'|1<<',') != 0 && m[0]&(1<<'=') != 0 ||
			m[0]&(1<<'%') != 0 && facts.escapedSeparator(b, m) ||
			m[0]&(1<<':'|1<<'%') != 0 && (m[0]&(1<<' '|1<<'\t'|1<<'=') != 0 || b[0] == ':' || b[0] == '/' || head&scalarEncoded != 0)) {
		return true
	}
	if (len(b) >= 6 && len(b) <= 64 && b[0] == '/') ||
		(len(b) >= 8 && len(b) <= 9 && head&scalarVersion != 0) {
		return true
	}
	if len(b) >= 6 && len(b) <= maxProofBytes && (b[0] == '{' || b[0] == '$' || b[0] == '#' || b[0] == '%' || b[0] == '<' || b[0] == '_' || b[0] == '[' || b[0] == '@' || b[0] >= 0x80) &&
		(m[1]&(1<<('{'&63)|1<<('['&63)|1<<('@'&63)) != 0 || m[0]&(1<<'<'|1<<'='|1<<'('|1<<'/'|1<<'%') != 0 || m[2]|m[3] != 0) {
		return true
	}
	if len(b) >= 24 && b[0] == '&' && m[0]&(1<<'#'|1<<';') == 1<<'#'|1<<';' {
		return true
	}
	if len(b) >= 12 && len(b) <= maxProofBytes && (m[0]&(1<<' '|1<<'\t'|1<<':'|1<<'.'|1<<'('|1<<'=') != 0 || m[1]&(1<<('{'&63)) != 0) {
		switch asciiLowerLUT[b[0]] {
		case 'a', 'b', 'c', 'd', 'f', 'i', 'j', 'k', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'x', 'y':
			return true
		}
	}
	if m[0]&((1<<'/')|(1<<':')) != 0 && head&scalarIsProduct != 0 && head&scalarArchive == 0 {
		return false
	}
	if len(b) >= 12 && head&scalarArchive != 0 {
		return true
	}
	if len(b) >= 3 && len(b) <= 192 && tailCue(m) {
		return true
	}
	if len(b) < 8 || len(b) > maxProofBytes {
		return false
	}
	if m[0]&(1<<':') != 0 && nativeProgramPath(b) {
		return true
	}
	const syntax = (1 << '<') | (1 << '(') | (1 << '=')
	if m[0]&syntax == 0 {
		return false
	}
	if m[0]&((1<<'<')|(1<<'.')|(1<<'?')) != 0 || m[1]&(1<<('_'&63)) != 0 && m[0]&(1<<'=') != 0 {
		return true
	}
	if m[0]&(1<<'(') == 0 {
		return false
	}
	return m[1]&(1<<('['&63)) != 0 || head&scalarBrowser != 0
}

// nonEncodedScalarMask0 / nonEncodedScalarMask1 mark ASCII bytes (< 128) outside
// the union of Base64 ([A-Za-z0-9+/=-_]) and percent ('%'). Any raw input
// containing a byte outside that union (or >= 128) cannot pass encodedScalar.
var nonEncodedScalarMask0, nonEncodedScalarMask1 = func() (uint64, uint64) {
	var m0, m1 uint64 = ^uint64(0), ^uint64(0)
	const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=-_%"
	for i := 0; i < len(alpha); i++ {
		c := alpha[i]
		if c < 64 {
			m0 &^= uint64(1) << c
		} else {
			m1 &^= uint64(1) << (c - 64)
		}
	}
	return m0, m1
}()

func hasRawOnlyPercentProofCue(raw []byte, rm, nm *[4]uint64) bool {
	// Keep raw suffix and delimiter proofs even when the normalized
	// representation can also be inspected.
	if rm[0]&(1<<'.'|1<<'=') != 0 ||
		maskHas(rm, '2') && (maskHas(rm, '6') || maskLetter(rm, 'c')) ||
		maskHas(rm, '0') && (maskLetter(rm, 'a') || maskLetter(rm, 'd')) ||
		maskLetter(rm, 'e') && maskHas(rm, '8') {
		return true
	}
	if !maskHas(rm, '%') {
		return false
	}
	const delimNorm0 = (1 << '&') | (1 << '=') | (1 << ',') | (1 << ';') | (1 << '.') | (1 << '/') | (1 << '\n') | (1 << '\r') | 1
	const delimNorm1 = 1 << ('\\' - 64)
	if (nm[0]&delimNorm0) == 0 && (nm[1]&delimNorm1) == 0 && (nm[2]|nm[3]) == 0 {
		return false
	}
	n := len(raw)
	for i := 0; i+2 < n; i++ {
		if raw[i] != '%' {
			continue
		}
		h1 := raw[i+1] | 0x20
		h2 := raw[i+2] | 0x20
		switch h1 {
		case '0':
			if h2 == '0' || h2 == 'a' || h2 == 'd' {
				return true
			}
		case '2':
			if h2 == '6' || h2 == 'c' || h2 == 'e' || h2 == 'f' {
				return true
			}
		case '3':
			if h2 == 'b' || h2 == 'd' {
				return true
			}
		case '5':
			if h2 == 'c' {
				return true
			}
		case 'e':
			if h2 == '8' {
				return true
			}
		}
		i += 2
	}
	return false
}

func mayBeEncodedScalarMask(raw []byte, m *[4]uint64) bool {
	return encodedScalarShape(len(raw), m)
}
func encodedScalarShape(n int, m *[4]uint64) bool {
	return n >= 8 && n <= 384 &&
		(m[2]|m[3]) == 0 && (m[0]&nonEncodedScalarMask0) == 0 && (m[1]&nonEncodedScalarMask1) == 0
}

// plainURLLayer accounts for every escape and the size of one entire
// transport layer. The normalized spelling may differ in letter case, so
// this permits only case-insensitive alphabet or delimiter exclusions.
func plainURLLayer(raw []byte, st *ragel.StreamStats) bool {
	return plainURLWidth(len(raw), st)
}

func plainURLWidth(n int, st *ragel.StreamStats) bool {
	if st.SingleLayerURL && st.BytesTotal == n && st.NormLen > 0 &&
		!st.QueryPlusDecoded && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		!maskHas(&st.RawByteMask, '+') && !maskHas(&st.NormByteMask, '%') {
		return true
	}
	if !st.HasDecoded || st.URLEncBytes == 0 || st.BytesTotal != n || st.NormLen <= 0 ||
		st.NestedLayers > 1 || st.QueryPlusDecoded || st.NullBytes != 0 ||
		st.HexUniEsc != 0 || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HTMLEntCount != 0 ||
		st.HighBytes != 0 || st.NormHighBytes != 0 || maskHas(&st.RawByteMask, '+') ||
		maskHas(&st.NormByteMask, '%') {
		return false
	}
	escapes := int(st.Freq['%'])
	return 3*escapes == st.URLEncBytes && n-st.NormLen == 2*escapes
}

func nonTokenURLLayer(raw []byte, st *ragel.StreamStats) bool {
	return st.URLEncBytes != 0 &&
		(st.NormByteMask[0]&nonEncodedScalarMask0 != 0 || st.NormByteMask[1]&nonEncodedScalarMask1 != 0) &&
		plainURLLayer(raw, st)
}

// Case alone never creates a new candidate. On a form track with a
// member expression, retain the spelling of identifiers after transport
// decoding. The search view can conflate distinct callback parameters.
func scalarTrackProof(raw []byte, sc *ragel.Scratch, form bool) (scalarProof, ragel.TrackKind) {
	return scalarTrackWithViews(raw, sc, form, nil)
}

func scalarTrackWithViews(raw []byte, sc *ragel.Scratch, form bool, views *fieldProjections) (scalarProof, ragel.TrackKind) {
	st := &sc.Stats
	const dataHTMLReq0 = 1<<':' | 1<<'/' | 1<<';' | 1<<','
	const shiftUTF7Req0 = 1<<'+' | 1<<'%'
	if (st.RawByteMask[0]&dataHTMLReq0 == dataHTMLReq0 && encodedBrowserDocument(raw, false)) ||
		(st.RawByteMask[0]&shiftUTF7Req0 != 0 && shiftedBrowserDocument(raw, form)) {
		return scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if st.RawByteMask[0]&shiftUTF7Req0 != 0 && views.shiftedSQLDocument(raw, form) {
		return scalarProof{ClassSQLi, "encoded_statement"}, ragel.TrackDecoded
	}
	if mayBeEncodedScalarMask(raw, &st.RawByteMask) && !nonTokenURLLayer(raw, st) {
		if p := views.encodedMasked(raw, &st.RawByteMask); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	const badMorphStatus = ragel.MorphemeStatusOverflowBytes | ragel.MorphemeStatusOverflowAtoms |
		ragel.MorphemeStatusOverflowComposites | ragel.MorphemeStatusOverflowDepth |
		ragel.MorphemeStatusInvalidEncoding | ragel.MorphemeStatusTruncated
	var proto *reactiveProtocolIOSpec
	var rawMorph *ragel.MorphemeSummary
	morphChecked := false
	morphBaseOK := false
	ensureMorph := func() bool {
		if morphChecked {
			return morphBaseOK
		}
		morphChecked = true
		if st.BytesTotal != len(raw) {
			return false
		}
		eng := globalRulesEng
		if eng == nil {
			eng = getRulesEngine()
		}
		if !sc.MorphemeReady() {
			if eng == nil || eng.prog == nil {
				return false
			}
			eng.prog.EnsureMorpheme(sc, raw)
		}
		if sc.Morpheme.Status == 0 || (sc.Morpheme.Status&badMorphStatus) != 0 {
			return false
		}
		morphBaseOK = true
		proto = &eng.reactive.proto
		rawMorph = &sc.Morpheme
		return true
	}
	canUseLazyMorph := func(force bool) bool {
		if sc.MorphemeReady() {
			return true
		}
		return force && len(raw)+st.NormLen >= 2048
	}
	rawLoader := func(force bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec) {
		if !canUseLazyMorph(force) || !ensureMorph() {
			return nil, nil, nil
		}
		return rawMorph, &sc.Morpheme.RawHits, proto
	}
	singleURL := st.SingleLayerURL && st.BytesTotal == len(raw) &&
		st.NormLen > 0 && st.NullBytes == 0 &&
		(!maskHas(&st.RawByteMask, '+') || form == st.QueryPlusDecoded)
	exactSingleURL := singleURL && !st.URLDecodedUpper && (st.RawByteMask[1]&0x07fffffe) == 0
	cleanRawToNormHigh := (st.HighBytes == 0 && st.NormHighBytes == 0) ||
		(st.HighBytes == 0 && st.ValidUTF8 && st.NormValidUTF8 && st.EvasionUnicodeHits == 0 &&
			!maskHas(&st.NormByteMask, 0xc2) && !maskHas(&st.NormByteMask, 0xe2) && !maskHas(&st.NormByteMask, 0xef))
	skipRedundantRawProve := singleURL && !st.URLDecodedUpper && st.HasDecoded &&
		(len(raw) != st.NormLen || st.QueryPlusDecoded) &&
		st.Backslashes == 0 && cleanRawToNormHigh && st.CommentHits == 0 &&
		!hasMagicB64OrSerLead(raw) && !(len(raw) >= 2 && raw[0] == 'P' && raw[1] == 'K') && (len(raw) == 0 || (raw[0]|32) != 'y') &&
		st.RawByteMask[0]&(1<<'\r'|1<<'\n'|1<<0|1<<'$') == 0 &&
		!maskHas(&st.NormByteMask, '%') &&
		(st.NormByteMask[0]&0xffffffff) == 0 &&
		!hasRawOnlyPercentProofCue(raw, &st.RawByteMask, &st.NormByteMask)
	if rawFacts := views.literals(sc, ragel.TrackRaw, len(raw)); !skipRedundantRawProve && rawFacts.scalarCue(raw, &st.RawByteMask) {
		if p := rawFacts.proveScalar(raw, &st.RawByteMask, rawLoader, false, views.assignments(false), nil); p.family != "" {
			return p, ragel.TrackRaw
		}
	}
	if st.HighBytes != 0 || st.RawByteMask[0]&(1<<'\r') != 0 {
		if p := foldedScalarProof(raw); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	var proved []byte
	// The witness is scoped to one field and one transformation. Never
	// reuse an unverified offset map, a partial scan or a private layer.
	var normalizedRecord *quoteIndex
	checkedPercent := false
	normChecked := false
	if st.HasDecoded && st.NormLen > 0 && (len(raw) != st.NormLen || st.QueryPlusDecoded || st.CommentHits != 0 || st.HighBytes != 0) {
		b := sc.NormBytes()
		normChecked = true
		if normFacts := views.literals(sc, ragel.TrackDecoded, len(b)); normFacts.scalarCue(b, &st.NormByteMask) {
			const maxExpression = 768
			if form && (st.URLEncBytes != 0 || st.QueryPlusDecoded) && len(raw) <= 3*maxExpression && len(b) <= maxExpression &&
				maskHas(&st.NormByteMask, '.') && (maskHas(&st.NormByteMask, '(') || maskHas(&st.NormByteMask, '=')) {
				var original [3 * maxExpression]byte
				if v, ok := views.text(raw, st, sc, true, original[:0]); ok && eqFoldASCII(v, b) {
					b = v
					// A different case-preserving spelling cannot borrow
					// escape or transfer evidence from the folded track.
					normFacts.record, normFacts.octets = nil, nil
					normFacts.source = normFacts.source.FoldedOnly()
					views.attachLayerRecord(&normFacts, sc, b, &st.NormByteMask, true)
					// Strict decoding succeeded, so the spelling cannot
					// contain a NUL that the private decoder would retain.
					checkedPercent = true
				}
			}
			if (checkedPercent || exactSingleURL) && maskHas(&st.NormByteMask, '{') && maskHas(&st.NormByteMask, '}') {
				if role, _ := scalarTemplate(b); role != "" {
					return scalarProof{ClassSSTI, role}, ragel.TrackDecoded
				}
			}
			var normLoader func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec)
			if len(b) == st.NormLen && (!checkedPercent || singleURL) {
				normLoader = func(force bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec) {
					if !canUseLazyMorph(force) || !ensureMorph() {
						return nil, nil, nil
					}
					return &sc.Morpheme, &sc.Morpheme.NormHits, proto
				}
			}
			if singleURL && !checkedPercent && !exactSingleURL && len(b) >= 8 && len(b) <= maxProofBytes &&
				(b[0] == '{' || b[0] == '[') && maskHas(&st.NormByteMask, '"') {
				var q quoteIndex
				normalizedRecord = &q
			}
			if p := normFacts.proveScalar(b, &st.NormByteMask, normLoader, false, views.assignments(true), normalizedRecord); p.family != "" {
				return p, ragel.TrackDecoded
			}
			proved = b
		} else if exactSingleURL && maskHas(&st.NormByteMask, '{') && maskHas(&st.NormByteMask, '}') {
			if role, _ := scalarTemplate(b); role != "" {
				return scalarProof{ClassSSTI, role}, ragel.TrackDecoded
			}
		}
		if st.NormHighBytes != 0 || st.NormByteMask[0]&(1<<'\r') != 0 {
			if fp := foldedScalarProof(b); fp.family != "" {
				return fp, ragel.TrackDecoded
			}
		}
		if !(st.SingleLayerURL && st.BytesTotal == len(raw) && st.HighBytes == 0 && st.NormHighBytes == 0 &&
			st.RawByteMask[0]&(1<<'\r'|1<<'\n'|1<<'$') == 0 && !maskHas(&st.RawByteMask, '\\') &&
			st.NormByteMask[0]&(1<<'\r'|1<<'\n'|1<<0x1b|1<<'%'|1<<'$') == 0) {
			if cp := views.streamedLineProof(sc, raw, b, false); cp.family != "" {
				return cp, ragel.TrackDecoded
			}
		}
	} else if st.HighBytes != 0 || st.RawByteMask[0]&(1<<'\r'|1<<'\n') != 0 ||
		st.RawByteMask[0]&(1<<'$'|1<<':') == (1<<'$'|1<<':') || maskHas(&st.RawByteMask, '\\') ||
		st.RawByteMask[0]&(1<<'%') != 0 && (st.RawByteMask[0]&(1<<'0'|1<<'1') != 0 || maskLetter(&st.RawByteMask, 'c') || maskLetter(&st.RawByteMask, 'e')) {
		if cp := views.streamedLineProof(sc, raw, nil, false); cp.family != "" {
			return cp, ragel.TrackDecoded
		}
	}
	const upperSensitiveMask0 = 1<<'\n' | 1<<'\r' | 1<<'(' | 1<<'=' | 1<<'<' | 1<<'"' | 1<<'\'' | 1<<'$' | 1<<'-' | 1<<0x1b | 1<<1 | 1<<3 | 1<<5
	const upperSensitiveMask1 = 1<<(0x60&63) | 1<<('\\'&63) | 1<<('['&63) | 1<<('{'&63)
	noCaseSensitiveCue := normChecked && singleURL &&
		(st.NormLen > 4 || !st.URLDecodedUpper) &&
		!(st.NormLen >= 30 && st.NormLen <= maxProofBytes && sc.NormBytes()[0] == 'p' && sc.NormBytes()[1] == 'k' && sc.NormBytes()[2] == 3) &&
		(proved == nil ||
			st.NormByteMask[0]&upperSensitiveMask0 == 0 &&
				st.NormByteMask[1]&upperSensitiveMask1 == 0 &&
				!(st.NormTrim.FirstByte == '/' && st.NormLen <= 64) &&
				st.NormTrim.FirstByte != 'r' &&
				!(st.NormTrim.FirstByte == 'g' && st.NormLen >= 16 && maskLetter(&st.NormByteMask, 'a') && maskLetter(&st.NormByteMask, 's') && maskLetter(&st.NormByteMask, 'v')) &&
				!(maskHas(&st.NormByteMask, '/') && maskHas(&st.NormByteMask, '.') && st.NormByteMask[0]&(1<<' '|1<<'\t') == 0) &&
				!(maskHas(&st.NormByteMask, '.') && maskLetter(&st.NormByteMask, 'e') && maskLetter(&st.NormByteMask, 'y') && maskLetter(&st.NormByteMask, 'j')))
	if !checkedPercent && st.URLEncBytes != 0 && len(raw) <= 3*maxProofBytes &&
		!(singleURL && st.NormLen > maxProofBytes) &&
		!(normChecked && exactSingleURL && st.NormHighBytes == 0 && !maskHas(&st.NormByteMask, '\r') && !(form && (st.CommentHits != 0 || maskHas(&st.NormByteMask, '%')))) &&
		!((normChecked && noCaseSensitiveCue || proved != nil && plainURLLayer(raw, st) &&
			st.RawByteMask[1]&0x07fffffe == 0 && !maskHas(&st.RawByteMask, '4') && !maskHas(&st.RawByteMask, '5')) &&
			st.NormHighBytes == 0 && !(maskHas(&st.NormByteMask, '{') && maskHas(&st.NormByteMask, '}')) &&
			!maskHas(&st.NormByteMask, '\r') && !(form && (st.CommentHits != 0 || maskHas(&st.NormByteMask, '%')))) {
		var decMorph *ragel.MorphemeSummary
		var decHits *[4]uint64
		if singleURL && sc.MorphemeReady() && ensureMorph() {
			decMorph = &sc.Morpheme
			decHits = &sc.Morpheme.NormHits
		}
		if exactSingleURL && st.NormLen <= maxProofBytes {
			if normChecked && proved == nil {
				proved = sc.NormBytes()
			}
			if p := views.checkPercentDecodedViewCore(sc.NormBytes(), proved, &st.NormByteMask, st, form, decMorph, decHits, proto, singleURL, sc, normalizedRecord); p.family != "" {
				return p, ragel.TrackDecoded
			}
		} else if views != nil {
			if dec, mask, ok := views.percent(raw, st, sc, form, false); ok && len(dec) <= maxProofBytes {
				if decMorph != nil && len(dec) != st.NormLen {
					decMorph, decHits = nil, nil
				}
				if p := views.checkPercentDecodedViewCore(dec, proved, &mask, st, form, decMorph, decHits, proto, singleURL, sc, normalizedRecord); p.family != "" {
					return p, ragel.TrackDecoded
				}
			}
		} else if len(raw) <= 512 {
			var smallBuf [512]byte
			var mask [4]uint64
			if dec, ok := singlePercentDecodeKeepNulMask(raw, form, smallBuf[:0], &mask); ok && len(dec) <= maxProofBytes {
				if decMorph != nil && len(dec) != st.NormLen {
					decMorph, decHits = nil, nil
				}
				if p := views.checkPercentDecodedViewCore(dec, proved, &mask, st, form, decMorph, decHits, proto, singleURL, sc, normalizedRecord); p.family != "" {
					return p, ragel.TrackDecoded
				}
			}
		} else if p := checkLargePercentDecodedViewCore(raw, proved, st, form, decMorph, decHits, proto, singleURL, sc); p.family != "" {
			return p, ragel.TrackDecoded
		}
	}
	return scalarProof{}, ragel.TrackRaw
}

func checkLargePercentDecodedViewCore(raw, proved []byte, st *ragel.StreamStats, form bool, morph *ragel.MorphemeSummary, hits *[4]uint64, proto *reactiveProtocolIOSpec, singleURL bool, sc *ragel.Scratch) scalarProof {
	var ubuf [3 * maxProofBytes]byte
	var mask [4]uint64
	dec, ok := singlePercentDecodeKeepNulMask(raw, form, ubuf[:0], &mask)
	if !ok || len(dec) > maxProofBytes {
		return scalarProof{}
	}
	if morph != nil && len(dec) != st.NormLen {
		morph, hits = nil, nil
	}
	return (*fieldProjections)(nil).checkPercentDecodedViewCore(dec, proved, &mask, st, form, morph, hits, proto, singleURL, sc, nil)
}

func (views *fieldProjections) checkPercentDecodedViewCore(dec, proved []byte, mask *[4]uint64, st *ragel.StreamStats, form bool, morph *ragel.MorphemeSummary, hits *[4]uint64, proto *reactiveProtocolIOSpec, singleURL bool, sc *ragel.Scratch, normalized *quoteIndex) scalarProof {
	if maskHas(mask, '{') && maskHas(mask, '}') {
		if role, _ := scalarTemplate(dec); role != "" {
			return scalarProof{ClassSSTI, role}
		}
	}
	sameSlice := len(dec) == len(proved) && (len(dec) == 0 || &dec[0] == &proved[0] || string(dec) == string(proved))
	if !sameSlice {
		caseFoldProved := singleURL && len(proved) == len(dec)
		// Only full, aligned projections of this field may reuse folded
		// literal evidence. Keep the original spelling for semantic checks.
		var facts literalEvidence
		var shared *quoteIndex
		if singleURL && sc != nil && st == &sc.Stats {
			plan := uriProofPlan
			if form {
				plan = formProofPlan
			}
			if caseFoldProved && normalized != nil && normalized.ready && plan.AlignedRecord(sc, len(dec), &normalized.record) {
				shared = normalized
			}
			source := plan.FoldedProjection(sc, len(dec))
			bits, known := source.Bits()
			facts = literalEvidence{bits: bits, known: known, size: len(dec), source: source}
		}
		if facts.scalarCue(dec, mask) {
			views.attachLayerRecord(&facts, sc, dec, mask, form)
			if p := facts.proveScalarCore(dec, mask, morph, hits, proto, caseFoldProved, shared); p.family != "" {
				return p
			}
		}
	}
	if mask[2]|mask[3] != 0 || maskHas(mask, '\r') {
		if fp := foldedScalarProof(dec); fp.family != "" {
			return fp
		}
	}
	if !maskHas(mask, 0) && len(dec) <= maxNumericView {
		if form && st.CommentHits != 0 && transportedSQL(dec, false) {
			return scalarProof{ClassSQLi, "encoded_statement"}
		}
		if mask[2]|mask[3] != 0 && foldedSQLRole(dec) != noSQLRole {
			return scalarProof{ClassSQLi, "encoded_statement"}
		}
		if form && maskHas(mask, '%') {
			cur := dec
			var nested [2][maxNumericView]byte
			for pass := 0; pass < 2 && findByte(cur, '%') >= 0; pass++ {
				nxt, ok := singlePercentDecodeUTF8(cur, true, nested[pass][:0])
				if !ok || len(nxt) >= len(cur) || len(nxt) > maxNumericView {
					break
				}
				cur = nxt
				if transportedSQL(cur, false) || foldedSQLRole(cur) != noSQLRole {
					return scalarProof{ClassSQLi, "encoded_statement"}
				}
			}
		}
	}
	return scalarProof{}
}

func foldedScalarProof(raw []byte) scalarProof {
	if len(raw) > maxNumericView || len(raw) < 3 {
		return scalarProof{}
	}
	var view [maxNumericView]byte
	var lex ragel.LexicalCursor
	fold := scalarFoldPlan.StartLexical(view[:], nil, recordWords, &lex)
	result := fold.Feed(raw, true)
	if result.Status != 0 || !result.Changed || result.Bytes == 0 {
		return scalarProof{}
	}
	b := view[:result.Bytes]
	if completeLaunchBytes(b) || !foldedDiagnosticLaunch(raw) && foldedDiagnosticLaunch(b) {
		return scalarProof{ClassCMDi, "folded_launch"}
	}
	// A compatibility glyph can change a tag, an attribute, or the
	// action inside it. Verify the complete element in one view.
	if inlineBrowserAction(b) {
		return scalarProof{ClassXSS, "folded_browser_action"}
	}
	if raw[0] >= 0x80 && b[0] == '<' && foldedEntityCall(b) {
		return scalarProof{ClassXSS, "folded_entity_call"}
	}
	// An ordinary external script include is common in source listings.
	// Require the alternate view to change the tag name itself. A
	// non-ASCII character in a path or label is not enough.
	if sliceHasPrefixASCII(b, "<script") && !sliceHasPrefixASCII(trimScalar(raw), "<script") {
		t, tail, ok := readBrowserTag(b)
		if ok && eqFoldASCII(t.name, "script") && !t.selfClosing && eqFoldASCII(trimScalar(tail), "</script>") &&
			browserAuthority(t.dest) && (len(t.kind) == 0 || eqFoldASCII(t.kind, "module") ||
			eqFoldASCII(t.kind, "text/javascript") || eqFoldASCII(t.kind, "application/javascript")) {
			return scalarProof{ClassXSS, "external_script"}
		}
	}
	if p := proveFoldedLayer(&fold, b); p.family != "" {
		return p
	}
	if p := foldedPromptSSRFProof(raw, b); p.family != "" {
		return p
	}
	tb := trimScalar(b)
	if directoryFoldedWildcard(tb) {
		return scalarProof{ClassNoSQLiLDAPi, "folded_directory_filter"}
	}
	if foldedSystemTraversal(tb) {
		return scalarProof{ClassPathTraversal, "folded_system_path"}
	}
	if findByte(tb, '%') >= 0 && findByte(raw, '%') < 0 {
		var decBuf [maxNumericView]byte
		if dec, ok := singlePercentDecodeUTF8(tb, false, decBuf[:0]); ok && len(dec) < len(tb) {
			if p := proveScalar(dec); p.family != "" {
				return p
			}
			if inlineBrowserAction(dec) {
				return scalarProof{ClassXSS, "folded_browser_action"}
			}
			if foldedSystemTraversal(dec) {
				return scalarProof{ClassPathTraversal, "folded_system_path"}
			}
		}
	}
	if transportedSQL(tb, false) {
		return scalarProof{ClassSQLi, "folded_sql_predicate"}
	}
	return scalarProof{}
}

func foldedSystemTraversal(b []byte) bool {
	if len(b) < 12 || len(b) > 512 {
		return false
	}
	dots := false
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '.' && b[i+1] == '.' && (b[i+2] == '/' || b[i+2] == '\\') {
			dots = true
			break
		}
	}
	if !dots {
		return false
	}
	for _, target := range [...]string{"/etc/passwd", "/etc/password", "/etc/shadow", "/etc/hosts", "\\etc\\passwd", "\\etc\\shadow", "\\etc\\hosts", "/proc/self/", "windows/win.ini", "windows\\win.ini"} {
		if sliceHasSuffixASCII(b, target) {
			return true
		}
	}
	return false
}

func trimScalar(b []byte) []byte {
	for len(b) > 0 && trimWSLUT[b[0]] {
		b = b[1:]
	}
	for len(b) > 0 && trimWSLUT[b[len(b)-1]] {
		b = b[:len(b)-1]
	}
	return b
}

func nativeProgramPath(b []byte) bool {
	return len(b) >= 8 && b[1] == ':' && (b[2] == '\\' || b[2] == '/') && isASCIIAlphaByte(b[0])
}

func foldedDiagnosticLaunch(b []byte) bool {
	b = trimScalar(b)
	name, rest := programWord(b)
	if eqFoldASCII(name, "ping") {
		name = []byte("ping")
	} else if eqFoldASCII(name, "ping6") {
		name = []byte("ping6")
	}
	rest = trimScalar(rest)
	return fieldplan.IdentifyProgram(name).Dialect == "ping" && len(rest) > 0 && rest[0] == '-' && networkOperand("ping", rest)
}

func proveScalar(b []byte) scalarProof {
	m := computeBytePresenceMask(b)
	return proveScalarMasked(b, &m)
}

func morphHitsAny(hits, mask *[4]uint64) bool {
	return ((hits[0] & mask[0]) | (hits[1] & mask[1]) | (hits[2] & mask[2]) | (hits[3] & mask[3])) != 0
}

func morphHitsRule(hits *[4]uint64, id ragel.MorphemeRuleID) bool {
	return (hits[id>>6] & (uint64(1) << (id & 63))) != 0
}

func canNoSQLScalar(b []byte, m *[4]uint64) bool {
	c0 := b[0] | 32
	if b[0] == '_' || (b[0] == '*' && maskHas(m, '$')) {
		return true
	}
	if (c0 == 'e' || c0 == 's') && m[0]&(1<<' '|1<<'\t') != 0 &&
		(m[0]&(1<<'"'|1<<'\'') != 0 || c0 == 'e' && len(b) > 48) {
		return true
	}
	if c0 == 't' && maskHas(m, '(') && maskHas(m, '.') {
		return true
	}
	if m[0]&(1<<'\''|1<<'"') != 0 && (maskHas(m, ';') || maskHas(m, '|')) {
		return true
	}
	if maskHas(m, '$') && maskHas(m, '{') && (maskHas(m, '\'') || maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '"')) {
		return true
	}
	return len(b) >= 24 && maskHas(m, '.') && maskHas(m, '{') && maskHas(m, '}') &&
		m[0]&(1<<' '|1<<'\t') != 0 && maskLetter(m, 'f') && maskLetter(m, 'g') && maskLetter(m, 'm')
}

func canObjectTemplateCorePreMask(b []byte, m *[4]uint64) bool {
	c0 := b[0] | 32
	switch b[0] {
	case '{':
		if len(b) >= 2 && b[1] != '"' && b[1] != '}' {
			return true
		}
	case '[':
		if m[0]&(1<<'.'|1<<'('|1<<')') == (1<<'.'|1<<'('|1<<')') && maskLetter(m, 'x') {
			return true
		}
	case '&':
		if len(b) >= 2 && b[1] == '#' {
			return true
		}
	case '<', '#', '$', '%', '@', '_', '\\', 0x80, 0xc2:
		return true
	}
	return maskHas(m, '<') ||
		(c0 == 'b' && len(b) >= 14 && b[6] == ':') ||
		((c0 == 'n' || c0 == 'd') && maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '.')) ||
		(jsonDigit(b[0]) && maskHas(m, '\n') && maskHas(m, '{') && maskHas(m, '}')) ||
		(c0 == 'c' && b[len(b)-1] == ')' && sliceHasPrefixASCII(b, "call ")) ||
		(c0 == 's' && b[len(b)-1] == '-' && sliceHasPrefixASCII(b, "select ")) ||
		(c0 == 'p' && len(b) >= 12 && b[4] == ':') ||
		(c0 == 'a' && len(b) >= 26 && b[1] == ':') ||
		(c0 == 'j' && len(b) >= 17 && b[4] == ':') ||
		(c0 == 'o' && len(b) >= 12 && maskHas(m, '%') && (b[1] == '%' || b[1] == ':')) ||
		(c0 == 'g' && len(b) >= 16 && (b[1]|32) == 'a' && (b[2]|32) == 's' && (b[3]|32) == 'v') ||
		(c0 == 'y' && len(b) >= 24 && (b[1]|32) == 'w')
}

func (facts literalEvidence) canObjectTemplatePreMask(b []byte, m *[4]uint64) bool {
	return canObjectTemplateCorePreMask(b, m) ||
		(maskHas(m, '\\') && maskHas(m, '.')) ||
		phpSerializeHandlerMaskPossible(m) ||
		(len(b) >= 15 && marshalBareMaskPossible(m)) ||
		(len(b) >= 24 && (spring4ShellMaskPossible(m) || rmiDGCMaskPossible(m))) ||
		(len(b) >= 28 && hessianMaskPossible(m)) ||
		facts.deserLitPreGate(b, m)
}

// Reuse the track's presence mask. Decoded private views accumulate a
// separate mask as they are written. None of these gates supplies evidence.
func proveScalarMasked(b []byte, m *[4]uint64) scalarProof {
	return literalEvidence{}.proveScalarCore(b, m, nil, nil, nil, false, nil)
}

func canLinkedCommandMasked(b []byte, m *[4]uint64) bool {
	if len(b) < 6 || len(b) > 512 {
		return false
	}
	if m[0]&(1<<'>'|1<<';') != 0 || m[1]&(1<<('|'&63)|1<<('^'&63)) != 0 || b[0] <= ' ' || b[0] == '/' || b[0] == '.' {
		return true
	}
	const leadMask = (uint32(1) << ('s' - 'a')) | (uint32(1) << ('e' - 'a')) | (uint32(1) << ('m' - 'a')) |
		(uint32(1) << ('c' - 'a')) | (uint32(1) << ('d' - 'a')) | (uint32(1) << ('w' - 'a'))
	c0 := (b[0] | 32) - 'a'
	return c0 < 26 && (leadMask&(uint32(1)<<c0)) != 0 && m[0]&(1<<' '|1<<'\t') != 0
}

func jsonMaskMayNeedSchemaCheck(n int, m *[4]uint64) bool {
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const (
		ofMask   = uint64(1)<<('o'-64) | uint64(1)<<('f'-64)
		anyMask  = ofMask | uint64(1)<<('a'-64) | uint64(1)<<('n'-64) | uint64(1)<<('y'-64)
		oneMask  = ofMask | uint64(1)<<('n'-64) | uint64(1)<<('e'-64)
		allMask  = ofMask | uint64(1)<<('a'-64) | uint64(1)<<('l'-64)
		propMask = uint64(1)<<('p'-64) | uint64(1)<<('r'-64) | uint64(1)<<('o'-64) | uint64(1)<<('e'-64) | uint64(1)<<('t'-64) | uint64(1)<<('i'-64) | uint64(1)<<('s'-64) | uint64(1)<<('y'-64)
		refMask  = uint64(1)<<('r'-64) | uint64(1)<<('e'-64) | uint64(1)<<('f'-64) | uint64(1)<<('d'-64) | uint64(1)<<('s'-64)
	)
	return (maskHas(m, '$') && low1&refMask == refMask) ||
		(n >= 45 && (low1&anyMask == anyMask || low1&oneMask == oneMask || low1&allMask == allMask)) ||
		(n >= 120 && low1&propMask == propMask)
}

func canUploadFilenamePreMask(raw []byte, trimmedLen int, m *[4]uint64) bool {
	if len(raw) < 4 || len(raw) > 512 || m[0]&(1<<'\n'|1<<'\r') != 0 {
		return false
	}
	percent := maskHas(m, '%')
	escape := maskHas(m, '\\') && maskLetter(m, 'u')
	wide := maskHas(m, 0xef) || maskHas(m, 0xe3) || maskHas(m, 0xe2) || maskHas(m, 0xf3) ||
		(percent && maskLetter(m, 'e') && maskHas(m, '8')) ||
		(escape && (maskHas(m, '0') || maskHas(m, '2') || maskLetter(m, 'd')))
	dot := maskHas(m, '.')
	if !dot && !wide && len(raw) > 4 && len(raw) < 200 {
		return false
	}
	if trimmedLen != len(raw) {
		return true
	}
	contentDisp := (m[0]&(1<<'"'|1<<'\'') != 0 && maskHas(m, ';') && maskHas(m, '=')) ||
		(percent && maskHas(m, '2') && maskHas(m, '3') && maskLetter(m, 'b') && maskLetter(m, 'd'))
	if m[0]&(1<<' '|1<<'\t') != 0 {
		last := raw[len(raw)-1]
		return contentDisp ||
			(dot && tailSafeExtDot(raw) > 4) ||
			((last == '.' || (percent && (last == '0' || last == '9'))) && cleanFilenameMask(m))
	}
	if wide || len(raw) <= 4 || contentDisp ||
		(raw[0] == '"' && raw[len(raw)-1] == '"') ||
		((maskHas(m, 0xbf) || maskHas(m, 0xdf) || percent) &&
			(maskHas(m, '\'') || (maskHas(m, '2') && (maskHas(m, '7') || maskHas(m, '0'))) || (maskHas(m, '0') && maskHas(m, '9')))) {
		return true
	}
	if !cleanFilenameMask(m) {
		return false
	}
	if maskHas(m, 0) || maskHas(m, ';') || maskHas(m, '|') || maskHas(m, ':') ||
		(len(raw) >= 200 && (m[2]|m[3]) != 0) {
		return true
	}
	return uploadPathAlphabet(m)
}

func canResourcePathPreMask(b []byte, m *[4]uint64) bool {
	if len(b) < 3 || len(b) > maxProofBytes {
		return false
	}
	return m[0]&(1<<'\n'|1<<'\r'|1<<'/'|1<<':'|1<<'='|1<<'.') != 0 ||
		m[1]&(1<<('\\'&63)|1<<('~'&63)) != 0 || (m[2]|m[3]) != 0 ||
		len(b) <= 4 || b[0] == '0' || (b[0]|32) == 'c' || (maskHas(m, '-') && maskLetter(m, 'x'))
}

func canServerScriptPreMask(raw []byte, m *[4]uint64) bool {
	if len(raw) < 6 || len(raw) > maxProofBytes {
		return false
	}
	tag := m[0]&(1<<'<'|1<<'%') == 1<<'<'|1<<'%'
	phpTag := m[0]&(1<<'<'|1<<'?') == 1<<'<'|1<<'?'
	razor := maskHas(m, '@') && maskHas(m, '{') && maskHas(m, '}')
	backtick := maskHas(m, '`') && (phpTag || maskHas(m, '#') || maskHas(m, '$'))
	dynamic := (maskHas(m, '$') || maskHas(m, '\\') && maskLetter(m, 'x')) && (maskHas(m, '(') || maskHas(m, '`') || phpTag)
	call := len(raw) <= 512 && maskHas(m, '(')
	const hyphenated = 1<<'-' | 1<<' '
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const psOrWebMaskA = (uint64(1) << ('w' - 64)) | (uint64(1) << ('i' - 64))
	const psOrWebMaskB = (uint64(1) << ('c' - 64)) | (uint64(1) << ('e' - 64))
	shell := len(raw) <= 512 && (m[0]&hyphenated == hyphenated && (low1&psOrWebMaskA != 0 && low1&psOrWebMaskB != 0) && (maskHas(m, '.') || maskLetter(m, 'x')) ||
		maskHas(m, '|') && maskHas(m, ':') && maskHas(m, '/') ||
		maskHas(m, '$') && maskHas(m, ';') && maskHas(m, '`'))
	return tag || phpTag || razor || backtick || dynamic || call || shell
}

func (facts literalEvidence) proveScalarCore(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, hits *[4]uint64, proto *reactiveProtocolIOSpec, caseFoldProved bool, shared *quoteIndex) scalarProof {
	var loader func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec)
	if morph != nil && hits != nil && proto != nil {
		loader = func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec) {
			return morph, hits, proto
		}
	}
	return facts.proveScalar(b, m, loader, caseFoldProved, assignmentInput{}, shared)
}

func (facts literalEvidence) proveScalar(b []byte, m *[4]uint64, loader func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec), caseFoldProved bool, list assignmentInput, shared *quoteIndex) scalarProof {
	var morph *ragel.MorphemeSummary
	var hits *[4]uint64
	var proto *reactiveProtocolIOSpec
	loadedEager := false
	loadedForced := false
	noSwallowed := false
	loadMorph := func(force bool) {
		if loadedForced || (!force && loadedEager) {
			return
		}
		if force {
			loadedForced = true
			loadedEager = true
		} else {
			loadedEager = true
		}
		if loader != nil {
			morph, hits, proto = loader(force)
			noSwallowed = morph != nil && hits != nil && proto != nil &&
				(m[0]&(1<<0|1<<'%')) == 0 &&
				!maskHas(m, '\\') &&
				(m[2]|m[3]) == 0 &&
				(morph.BoundMask&(ragel.MorphBoundString|ragel.MorphBoundCommentCand|ragel.MorphBoundControlChar|ragel.MorphBoundUnparseable)) == 0
		}
	}

	canCleanNoSwallowed := (m[0]&(1<<0|1<<'%')) == 0 && !maskHas(m, '\\') && (m[2]|m[3]) == 0
	loadCleanMorph := func() {
		if canCleanNoSwallowed {
			loadMorph(false)
		}
	}

	const (
		pfJSONLarge uint32 = 1 << iota
		pfUploadFile
		pfDirOrTabCmd
		pfLog4j
		pfResourcePath
		pfCRLF
		pfHPP
		pfShortServer
		pfUploadCfg
		pfUploadPart
		pfMultipartScript
		pfNativeCmd
		pfStructuredJSON
		pfNoSQL
		pfSQLDoc
		pfBrowserXSS
		pfServerScript
		pfObjectTemplate
	)

	const preCmdMask0 = 1<<'>' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'(' | 1<<')' | 1<<'-' | 1<<'\'' | 1<<'"' | 1<<'=' | 1<<'$' | 1<<'\n' | 1<<' ' | 1<<'\t' | 1<<'#' | 1<<'.' | 1<<'/' | 1<<':' | 1<<'%' | 1<<8 | 1<<'\f' | 1<<'\v'
	const preCmdMask1 = 1<<('|'&63) | 1<<('^'&63) | 1<<('\\'&63) | 1<<(0x60&63)
	const preCmdSyntax0 = 1<<'>' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'(' | 1<<')' | 1<<'\'' | 1<<'"' | 1<<'$' | 1<<'\n' | 1<<' ' | 1<<'\t' | 1<<'#' | 1<<'%' | 1<<8 | 1<<'\f' | 1<<'\v'
	if len(b) >= 3 && ((m[0]&preCmdSyntax0) != 0 || (m[1]&preCmdMask1) != 0 || (m[2]|m[3]) != 0 || b[0] <= ' ' || b[0] == '-' || ((b[0]|32) == 'v' && len(b) > 9 && sliceHasPrefixASCII(b, "vbscript:"))) &&
		((m[0]&preCmdMask0) != 0 || (m[1]&preCmdMask1) != 0 || (m[2]|m[3]) != 0 || b[0] <= ' ') {
		if (canLinkedCommandMasked(b, m) && linkedCommandMasked(b, m)) ||
			(len(b) >= 6 && len(b) <= 512 && ((b[0] == '\\' && maskHas(m, '{') && maskHas(m, '}')) || ((b[0]|32) == 's' && m[0]&(1<<'('|1<<')') == 1<<'('|1<<')') || ((b[0]|32) == 'h' && m[0]&(1<<'?'|1<<'='|1<<';'|1<<'#') == 1<<'?'|1<<'='|1<<';'|1<<'#')) && embeddedOperation(b)) ||
			m[0]&(1<<'#'|1<<';') == 1<<'#'|1<<';' && quotedOperation(b) ||
			maskHas(m, '(') && nativeExpression(trimScalar(b)) {
			return scalarProof{ClassCMDi, "linked_command"}
		}
		if len(b) >= 7 && len(b) <= 512 && b[0] == '-' && executionOption(b) {
			return scalarProof{ClassCMDi, "execution_option"}
		}
		if len(b) > 9 && sliceHasPrefixASCII(b, "vbscript:") && browserActionCall(b[9:]) {
			return scalarProof{ClassXSS, "script_destination"}
		}
		if maskHas(m, '|') && m[0]&(1<<' '|1<<'\t'|1<<'/'|1<<':'|1<<'.'|1<<'\''|1<<'"') != 0 {
			loadCleanMorph()
			if (!noSwallowed || morphHitsRule(hits, proto.cmdShellRule)) && transferReceiver(b) {
				return scalarProof{ClassCMDi, "transfer_pipeline"}
			}
		}
		const splitProgramForbidden0 = (uint64(0x3ff) << '0') | 1<<':' | 1<<',' | 1<<'.' | 1<<'/' | 1<<'=' | 1<<'-'
		if len(b) <= 192 &&
			(len(b) <= 64 && m[0]&(1<<'\''|1<<'"') != 0 && m[0]&splitProgramForbidden0 == 0 && splitProgram(b) ||
				m[0]&(1<<'='|1<<';'|1<<'$') == 1<<'='|1<<';'|1<<'$' && boundProgram(b)) {
			return scalarProof{ClassCMDi, "constructed_program"}
		}
		// Whole substitutions, command boundaries, quoted byte sequences
		// and interrupted addresses each require their own punctuation.
		if ((tailCue(m) || m[0]&(1<<'$'|1<<'\'') == 1<<'$'|1<<'\'') && interruptedOperationMasked(b, m)) ||
			(len(b) >= 10 && len(b) <= 192 && m[0]&(0x3ff<<'0') != 0 && maskHas(m, '.') &&
				(m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || maskHas(m, 0x85) || maskHas(m, 0xe2)) && interruptedAddressOperation(b)) {
			return scalarProof{ClassCMDi, "shell_command"}
		}
		if (maskHas(m, '\n') || maskHas(m, '=') && (maskHas(m, 0x60) || maskHas(m, '$'))) && commandRecord(b) {
			return scalarProof{ClassCMDi, "embedded_command"}
		}
	}

	orig := b
	b = trimScalar(b)
	if len(b) != len(orig) {
		facts.octets = nil
	}
	n := len(b)
	if n == 0 {
		return scalarProof{}
	}

	var famMask uint32
	if !caseFoldProved && n >= 32 && n <= 16384 && (b[0] == '{' || b[0] == '[') {
		famMask |= pfJSONLarge
	}
	if !caseFoldProved && canUploadFilenamePreMask(orig, n, m) {
		famMask |= pfUploadFile
	}
	if n >= 4 && n <= 512 && (maskHas(m, '\\') || m[0]&(1<<'('|1<<')'|1<<'\t') != 0 || m[0]&(1<<'*'|1<<'='|1<<'&') == (1<<'*'|1<<'='|1<<'&')) {
		famMask |= pfDirOrTabCmd
	}
	if n >= 7 && n <= 512 && b[0] == '$' && m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' &&
		m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63) {
		famMask |= pfLog4j
	}
	if (!caseFoldProved || n <= 4 || maskHas(m, '/') && maskHas(m, '.') && m[0]&(1<<' '|1<<'\t') == 0) &&
		canResourcePathPreMask(b, m) {
		famMask |= pfResourcePath
	}
	if len(orig) >= 6 && len(orig) <= 1536 && orig[0] != '"' && orig[0] != '-' && m[0]&(1<<'\n'|1<<'\r') != 0 {
		famMask |= pfCRLF
	}
	if n >= 6 && n <= maxProofBytes &&
		(!caseFoldProved ||
			maskHas(m, '.') && maskLetter(m, 'j') && maskLetter(m, 'e') && maskLetter(m, 'y') ||
			maskHas(m, '=') && m[0]&(1<<'&'|1<<';') != 0 ||
			maskHas(m, '\n') ||
			n <= 64 && b[0] == '/' ||
			n <= 9 && (b[0]|32) == 'h' && maskHas(m, '/')) &&
		(maskHas(m, '\n') ||
			(maskHas(m, '=') && m[0]&(1<<'&'|1<<';'|1<<','|1<<'%') != 0) ||
			(maskHas(m, '%') && ((maskHas(m, '2') && (maskHas(m, '6') || maskLetter(m, 'c'))) || (maskHas(m, '0') && maskLetter(m, 'a')))) ||
			m[0]&(1<<'.') != 0 && maskLetter(m, 'j') && maskLetter(m, 'e') && maskLetter(m, 'y') ||
			(maskHas(m, '}') && m[0]&(1<<'\''|1<<'"') != 0 && jwtDecomposedHeader.possible(m) && jwtDecomposedSig.possible(m)) ||
			n <= 64 && b[0] == '/' ||
			n <= 9 && (b[0]|32) == 'h' && maskHas(m, '/') ||
			n >= 12 && (b[0] == ':' || isASCIIAlphaByte(b[0]) || (n >= 23 && m[0]&(1<<','|1<<':'|1<<' ') == (1<<','|1<<':'|1<<' '))) &&
				((m[0]&(1<<' '|1<<'/') == 1<<' '|1<<'/' && !((b[0]|32) == 'h' && (sliceHasPrefixASCII(b, "https://") || sliceHasPrefixASCII(b, "http://")))) ||
					maskHas(m, ':') && mayBeSingleLineHeaderSpoofLead(b, m) && !((b[0]|32) == 'h' && m[0]&(1<<' '|1<<'\t') == 0 && (sliceHasPrefixASCII(b, "https://") || sliceHasPrefixASCII(b, "http://"))))) {
		famMask |= pfHPP
	}
	srvPre := !caseFoldProved && canServerScriptPreMask(b, m)
	if n >= 6 && n < 8 {
		if srvPre {
			famMask |= pfShortServer
		}
	} else if n >= 8 && n <= maxProofBytes {
		if (!caseFoldProved || m[0]&(1<<1|1<<3|1<<5) != 0) &&
			(m[0]&(1<<'<'|1<<'='|1<<3|1<<'\n'|1<<'\r'|1<<'/'|1<<'+'|1<<'.'|1<<':'|1<<';') != 0 || maskHas(m, '_') || maskHas(m, '\\') ||
				(n >= 263 && b[257] == 'u') || (n >= 30 && b[0] == 'P' && b[1] == 'K')) &&
			(m[0]&(1<<'<'|1<<' '|1<<'\t'|1<<'='|1<<3|1<<'\n') != 0 || maskHas(m, '_') || maskHas(m, '\\') ||
				(n >= 263 && b[257] == 'u') || (n >= 30 && b[0] == 'P' && b[1] == 'K')) {
			famMask |= pfUploadCfg
		}
		if !caseFoldProved && n >= 16 && m[0]&(1<<'='|1<<':'|1<<'*') != 0 {
			low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
			const fnameLetters = (uint64(1) << ('f' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('l' - 64)) |
				(uint64(1) << ('e' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('m' - 64))
			const cdispLetters = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
				(uint64(1) << ('t' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('i' - 64)) |
				(uint64(1) << ('s' - 64)) | (uint64(1) << ('p' - 64))
			canFname := (low1&fnameLetters) == fnameLetters && (m[0]&((1<<'=')|(1<<'*')|(1<<':')) != 0) && facts.contains(b, 1<<factFile)
			canCDisp := (low1&cdispLetters) == cdispLetters && (m[0]&((1<<':')|(1<<'-')) == ((1 << ':') | (1 << '-'))) && facts.contains(b, 1<<factDisposition)
			if canFname || canCDisp || (uploadH2Method.possible(m) && uploadH2Path.possible(m) && facts.contains(b, 1<<factPath)) {
				famMask |= pfUploadPart
			}
		}
		if n >= 40 && b[0] == '-' && b[1] == '-' && maskHas(m, '\n') && (maskHas(m, ':') || maskHas(m, '=')) {
			famMask |= pfMultipartScript
		}
		if m[0]&(1<<':') != 0 && nativeProgramPath(b) {
			famMask |= pfNativeCmd
		}
		if (b[0] == '{' && m[0]&(1<<'"'|1<<':') == (1<<'"'|1<<':')) || (b[0] == '[' && maskHas(m, '"')) || (n <= 1024 && (b[0] == '{' || b[0] == 0xef)) {
			famMask |= pfStructuredJSON
		}
		if (!caseFoldProved ||
			(m[0]&(1<<'\''|1<<'=') == 1<<'\''|1<<'=' && maskHas(m, '|')) ||
			(maskHas(m, '.') && maskHas(m, '{') && maskHas(m, '}'))) && canNoSQLScalar(b, m) {
			famMask |= pfNoSQL
		}
		if n <= maxNumericView && (((isASCIIAlphaByte(b[0]) || b[0] == '_') && m[0]&(1<<'*'|1<<'('|1<<':'|1<<'>'|1<<'<') != 0) ||
			(n >= 24 && m[0]&(1<<' '|1<<'/'|1<<'?'|1<<'=') == (1<<' '|1<<'/'|1<<'?'|1<<'='))) {
			famMask |= pfSQLDoc
		}
		if browserFieldCandidate(b, m) {
			famMask |= pfBrowserXSS
		}
		if srvPre {
			famMask |= pfServerScript
		}
		if (!caseFoldProved || (b[0]|32) == 'g' || b[0] == '{' || b[0] == '%' || b[0] == '\\' || b[0] == '&') &&
			facts.canObjectTemplatePreMask(b, m) {
			famMask |= pfObjectTemplate
		}
	}

	if famMask == 0 {
		return scalarProof{}
	}

	morphTrackOf := func(force bool) (ragel.TrackKind, *reactiveWebDataSpec) {
		loadMorph(force)
		var tr ragel.TrackKind
		var webSpec *reactiveWebDataSpec
		if morph != nil && hits != nil {
			if hits == &morph.NormHits {
				tr = ragel.TrackDecoded
			}
			webSpec = &getRulesEngine().reactive.web
		}
		return tr, webSpec
	}

	// Share only facts computed on this exact view. Trimmed names and
	// private decodes keep their own masks and literal matching.
	records := unknownScalarFacts
	if consumers := famMask & (pfHPP | pfUploadCfg | pfUploadFile); (consumers != 0 || famMask&pfResourcePath != 0) && len(b) == len(orig) {
		records = facts.scalarRecords(len(b), m)
		if records == unknownScalarFacts && consumers&(consumers-1) != 0 && maskHas(m, '%') {
			records = classifyScalarLiterals(b, m)
		}
	}
	var quotes *quoteIndex
	if famMask&pfStructuredJSON != 0 && n >= 8 && n <= maxProofBytes {
		quotes = shared
		if quotes == nil || len(b) != len(orig) {
			var index quoteIndex
			quotes = &index
		}
	}
	for famMask != 0 {
		bit := uint32(1) << bits.TrailingZeros32(famMask)
		famMask &^= bit
		switch bit {
		case pfJSONLarge:
			schemaPossible := true
			if b[0] == '{' && maskHas(m, '"') && (m[0]&(1<<0|1<<'%')) == 0 && !maskHas(m, '\\') && (m[2]|m[3]) == 0 &&
				jsonMaskMayNeedSchemaCheck(n, m) {
				loadMorph(true)
				if morph != nil && hits != nil && proto != nil && !morph.Status.HasOverflow() {
					schemaPossible = morphHitsAny(hits, &proto.jsonParserMask)
				}
			}
			var q *quoteIndex
			if famMask&pfStructuredJSON != 0 && quotes != nil && (b[0] == '{' && m[0]&(1<<'"'|1<<':') == 1<<'"'|1<<':' || b[0] == '[' && maskHas(m, '"')) {
				q = quotes
			}
			if p := q.scan(b, true, !facts.known || facts.bits&(1<<factSchema) != 0, schemaPossible, m); p.family != "" {
				return p
			}
		case pfUploadFile:
			if p := uploadFilenameTokens(orig, false, m, records); p.family != "" {
				return p
			}
			if n >= 4 && n <= 512 && n != len(orig) {
				if p := uploadFilenameProof(b, false); p.family != "" {
					return p
				}
			}
		case pfDirOrTabCmd:
			if (maskHas(m, '\\') || m[0]&(1<<'('|1<<')') != 0 || m[0]&(1<<'*'|1<<'='|1<<'&') == 1<<'*'|1<<'='|1<<'&') && directoryTransition(b) {
				return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
			}
			if maskHas(m, '\t') && findByte(b, '\t') >= 0 && findByte(b, ' ') < 0 && foldedDiagnosticLaunch(b) {
				return scalarProof{ClassCMDi, "folded_launch"}
			}
		case pfLog4j:
			if p := log4jLookupProof(b); p.family != "" {
				return p
			}
		case pfResourcePath:
			if b[0] != '/' && b[0] != '\\' && len(b) > 64 {
				loadCleanMorph()
			}
			if b[0] == '/' || b[0] == '\\' || len(b) <= 64 || !noSwallowed || morphHitsAny(hits, &proto.pathMask) {
				link := list.link
				if len(b) != len(orig) {
					link = nil
				}
				if p := link.resourcePathFacts(b, m, records); p.family != "" {
					return p
				}
			}
		case pfCRLF:
			if cp := (*fieldProjections)(nil).checkLineViews(orig, nil, false, m, nil, nil, facts, literalEvidence{}); cp.family != "" {
				return cp
			}
		case pfHPP:
			if len(b) != len(orig) {
				list.wire = nil
			}
			if p := list.hppScalarTokens(nil, b, m, records); p.family != "" {
				return p
			}
		case pfShortServer:
			loadCleanMorph()
			if !noSwallowed || maskHas(m, '@') || maskHas(m, '<') && maskHas(m, '?') ||
				(morph.PairFlags&(ragel.MorphPairDoubleBrace|ragel.MorphPairDollarBrace)) != 0 ||
				morphHitsAny(hits, &proto.serverMask) {
				return serverScriptProofMasked(b, m)
			}
			return scalarProof{}
		case pfUploadCfg:
			loadCleanMorph()
			if !noSwallowed || m[0]&(1<<1|1<<3|1<<5) != 0 || (n >= 263 && b[257] == 'u') ||
				morphHitsAny(hits, &proto.uploadCfgMask) || morphHitsAny(hits, &proto.uploadExtMask) {
				if p := facts.uploadConfigWithTokens(b, m, records); p.family != "" {
					return p
				}
			}
		case pfUploadPart:
			loadCleanMorph()
			if !noSwallowed || morphHitsAny(hits, &proto.uploadPartMask) {
				if p := facts.uploadExcerpt(b, m); p.family != "" {
					return p
				}
			}
		case pfMultipartScript:
			if p := multipartFieldScriptProof(b); p.family != "" {
				return p
			}
		case pfNativeCmd:
			if completeLaunchBytes(b) {
				return scalarProof{ClassCMDi, "shell_command"}
			}
		case pfStructuredJSON:
			if b[0] == '{' && m[0]&(1<<'"'|1<<':') == (1<<'"'|1<<':') || b[0] == '[' && maskHas(m, '"') {
				var morphTrack ragel.TrackKind
				var webSpec *reactiveWebDataSpec
				if !maskHas(m, '\\') && (m[2]|m[3]) == 0 &&
					m[0]&(1<<';'|1<<'\''|1<<'\n'|1<<'\r'|1<<'*'|1<<'?'|1<<'$'|1<<'\v'|1<<'\f') == 0 &&
					m[0]&(1<<'('|1<<')'|1<<'.') != (1<<'('|1<<')'|1<<'.') {
					morphTrack, webSpec = morphTrackOf(true)
				}
				if quotes != nil && !canSkipStructuredArgument(b, m, morph, morphTrack, webSpec) && quotes.requiresArgument(b) {
					var jf argumentFacts
					var eligible *argumentFacts
					if n <= 1024 && m[2]|m[3] == 0 && m[0]&((1<<32-1)|1<<'\''|1<<'$') == 0 && !maskHas(m, '\\') {
						eligible = &jf
					}
					if p, _ := readArgumentView(b, nil, eligible, quotes); p.family != "" {
						return p
					}
					if jf.ordinary {
						continue
					}
				}
			}
			if n <= 1024 && (b[0] == '{' || b[0] == 0xef) {
				if p := jsonParserDifferentialIndexed(b, m, quotes); p.family != "" {
					return p
				}
			}
		case pfNoSQL:
			var morphTrack ragel.TrackKind
			var webSpec *reactiveWebDataSpec
			if !maskHas(m, '\\') {
				morphTrack, webSpec = morphTrackOf(false)
			}
			if p := facts.noSQLScalarReactive(b, m, morph, morphTrack, webSpec); p.family != "" {
				return p
			}
		case pfSQLDoc:
			if ((isASCIIAlphaByte(b[0]) || b[0] == '_') && m[0]&(1<<'*'|1<<'('|1<<':'|1<<'>'|1<<'<') != 0 && sqlDocumentPredicate(b)) ||
				(n >= 24 && m[0]&(1<<' '|1<<'/'|1<<'?'|1<<'=') == 1<<' '|1<<'/'|1<<'?'|1<<'=' && loggedRequestTargetSQL(b)) {
				return scalarProof{ClassSQLi, "document_predicate"}
			}
		case pfBrowserXSS:
			if !(m[0]&(1<<'/'|1<<':') != 0 && scalarProduct(b) &&
				m[0]&(1<<';'|1<<'='|1<<'"'|1<<'\''|1<<'<'|1<<'$'|1<<'%'|1<<'\n'|1<<'\r') == 0 &&
				m[1]&(1<<(0x60&63)|1<<('['&63)|1<<('{'&63)|1<<('\\'&63)) == 0) {
				var morphTrack ragel.TrackKind
				var webSpec *reactiveWebDataSpec
				if !maskHas(m, '\\') {
					morphTrack, webSpec = morphTrackOf(false)
				}
				if chain := BrowserScalarReactive(b, m, morph, morphTrack, webSpec); chain != "" {
					if chain == "process_invocation" {
						return scalarProof{ClassCMDi, chain}
					}
					return scalarProof{ClassXSS, chain}
				}
			}
		case pfServerScript:
			loadCleanMorph()
			if !noSwallowed || maskHas(m, '@') || maskHas(m, '<') && maskHas(m, '?') ||
				(morph.PairFlags&(ragel.MorphPairDoubleBrace|ragel.MorphPairDollarBrace)) != 0 ||
				morphHitsAny(hits, &proto.serverMask) {
				if p := serverScriptProofMasked(b, m); p.family != "" {
					return p
				}
			}
		case pfObjectTemplate:
			var morphTrack ragel.TrackKind
			var webSpec *reactiveWebDataSpec
			if !maskHas(m, '\\') {
				morphTrack, webSpec = morphTrackOf(false)
			}
			if !noSwallowed || canObjectTemplateCorePreMask(b, m) || morphHitsRule(hits, proto.objDeserRule) {
				if p := facts.objectTemplateReactive(b, m, morph, morphTrack, webSpec); p.family != "" {
					return p
				}
			}
		}
	}
	return scalarProof{}
}

func (s *payloadStream) scalarWitness(r *PayloadDetection) bool {
	st := &s.ws.sc.Stats
	lexical := s.lexicalBytes()
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || st.HasFences ||
		len(s.bytes) != len(s.raw) || st.BytesTotal != len(lexical) {
		return false
	}
	if st.NullBytes != 0 {
		if p := utf16XMLDTDProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: true}
			return true
		}
		if p := binaryNulDeserProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: false}
			return true
		}
		if st.Freq[0] == 0 && len(lexical) >= 9 && len(lexical) <= 256 && nulEncodedNavigation(lexical) {
			r.Alert, r.Review, r.Family = true, false, ClassOpenRedirect
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: "scheme_boundary", Decoded: true}
			return true
		}
		if p := uploadFilenameProof(s.raw, false); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: st.RawByteMask[0]&1 == 0}
			return true
		}
		if st.RawByteMask[0]&1 == 0 {
			if p := resourcePathProof(s.raw); p.family != "" {
				r.Alert, r.Review, r.Family = true, false, p.family
				r.Source, r.Risk = PayloadFromBehavior, 1
				r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: true}
				return true
			}
			if st.RawByteMask[0]&(1<<'\n') != 0 {
				if p := requestRecordProof(s.raw); p.family != "" {
					r.Alert, r.Review, r.Family = true, false, p.family
					r.Source, r.Risk = PayloadFromBehavior, 1
					r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: p.start, ByteEnd: p.end, DominantChain: p.chain, Decoded: p.decoded}
					return true
				}
			}
			if p := percentNulSQLProof(s.raw, false); p.family != "" {
				r.Alert, r.Review, r.Family = true, false, p.family
				r.Source, r.Risk = PayloadFromBehavior, 1
				r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: true}
				return true
			}
			if p := jsonParserDifferential(s.raw, true); p.family != "" {
				r.Alert, r.Review, r.Family = true, false, p.family
				r.Source, r.Risk = PayloadFromBehavior, 1
				r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: true}
				return true
			}
			if p := hppScalarProof(s.raw); p.family != "" {
				r.Alert, r.Review, r.Family = true, false, p.family
				r.Source, r.Risk = PayloadFromBehavior, 1
				r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: true}
				return true
			}
		}
		if p := uploadConfigProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: st.RawByteMask[0]&1 == 0}
			return true
		}
		if p := uploadPartExcerptProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: st.RawByteMask[0]&1 == 0}
			return true
		}
		if p := serverScriptProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: st.RawByteMask[0]&1 == 0}
			return true
		}
		return false
	}
	// A pre-scan alphabet conversion shortens the lexical track. Validate
	// its end marker, and keep the original spelling for all subranges.
	folded := s.ws.mathFoldCount != 0
	if folded && (len(s.ws.mathFoldOff) != len(lexical)+1 || int(s.ws.mathFoldOff[len(lexical)]) != len(s.raw)) {
		return false
	}
	if st.RawByteMask[0]&(1<<'\n') != 0 {
		if p := requestRecordProof(s.raw); p.family != "" {
			r.Alert, r.Review, r.Family = true, false, p.family
			r.Source, r.Risk = PayloadFromBehavior, 1
			r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteStart: p.start, ByteEnd: p.end, DominantChain: p.chain, Decoded: p.decoded}
			return true
		}
	}
	if len(s.raw) >= 256 && interruptedFieldMask(&st.RawByteMask) && s.fieldWitness(r) {
		return true
	}
	p, tr := scalarTrackProof(lexical, s.ws.sc, false)
	if p.family == "" {
		p, tr = destinationTrack(lexical, s.ws.sc, incidentalDestination, nil, false)
	}
	if p.family == "" && st.URLEncBytes > 0 && encodedBrowserDocument(lexical, true) {
		p, tr = scalarProof{ClassXSS, "encoded_document"}, ragel.TrackDecoded
	}
	if p.family == "" && st.URLEncBytes > 0 {
		if dp := payloadRawPercentDeserProof(lexical); dp.family != "" {
			p, tr = dp, ragel.TrackDecoded
		}
	}
	if p.family == "" && folded && foldedSQLRole(s.raw) != noSQLRole {
		p, tr = scalarProof{ClassSQLi, "obscured_query"}, ragel.TrackDecoded
	}
	if p.family == "" {
		p = windowsResourcePathProof(trimScalar(lexical), true)
	}
	if p.family == "" {
		return false
	}
	r.Alert, r.Review, r.Family = true, false, p.family
	r.Source, r.Risk = PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{Index: r.Evidence.Index, Localized: true, ByteEnd: len(s.bytes), DominantChain: p.chain, Decoded: folded || tr == ragel.TrackDecoded}
	return true
}

func percentNulSQLProof(raw []byte, queryPlus bool) scalarProof {
	if len(raw) < 12 || len(raw) > 3*maxNumericView {
		return scalarProof{}
	}
	var clean [maxNumericView]byte
	n := 0
	sawNul := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == 0 {
			return scalarProof{}
		}
		if c == '%' {
			if i+2 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) {
				return scalarProof{}
			}
			v := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			i += 2
			if v == 0 {
				sawNul = true
				continue
			}
			if (v < 0x20 && v != '\t' && v != '\n' && v != '\r') || v == 0x7f || n >= len(clean) {
				return scalarProof{}
			}
			clean[n] = v
			n++
			continue
		}
		if queryPlus && c == '+' {
			c = ' '
		}
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c == 0x7f || n >= len(clean) {
			return scalarProof{}
		}
		clean[n] = c
		n++
	}
	if !sawNul || n < 8 {
		return scalarProof{}
	}
	if transportedSQL(clean[:n], true) {
		return scalarProof{ClassSQLi, "nul_split_sql"}
	}
	return scalarProof{}
}

func loggedRequestTargetSQL(b []byte) bool {
	if len(b) < 24 || len(b) > maxNumericView || findByte(b, '\n') >= 0 || findByte(b, '\r') >= 0 || !recordMethod(b) {
		return false
	}
	sp := findByte(b[:8], ' ')
	if sp < 3 || sp+2 >= len(b) || b[sp+1] != '/' {
		return false
	}
	target := b[sp+1:]
	if i := findLastByte(target, ' '); i >= 0 && operandStarts(target[i+1:], "HTTP/") {
		target = target[:i]
	}
	qIdx := findByte(target, '?')
	if qIdx < 1 || qIdx+12 >= len(target) {
		return false
	}
	rem := target[qIdx+1:]
	var dbuf [maxNumericView]byte
	for pairs := 0; len(rem) > 0 && pairs < 16; pairs++ {
		var pair []byte
		if amp := findByte(rem, '&'); amp >= 0 {
			pair, rem = rem[:amp], rem[amp+1:]
		} else {
			pair, rem = rem, nil
		}
		eq := findByte(pair, '=')
		if eq < 1 || eq+10 >= len(pair) {
			continue
		}
		val := pair[eq+1:]
		if findByte(val, '%') >= 0 || findByte(val, '+') >= 0 {
			dec, ok := singlePercentDecodeUTF8(val, true, dbuf[:0])
			if !ok {
				continue
			}
			val = dec
		}
		val = trimScalar(val)
		if len(val) >= 12 && val[0] == '(' && scalarSubquery(val) {
			return true
		}
	}
	return false
}
