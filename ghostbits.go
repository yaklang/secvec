package secvec

import (
	"bytes"

	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPGhostBitsFlags classifies Java/JVM UTF-16 char-to-byte narrowing truncation
// ("Ghost Bits" / Cast Attack: (byte) ch, ch & 0xFF, writeBytes, charToHex, RFC2231Utility, BCEL).
const (
	HTTPGhostBitsCastPayload      uint16 = 1 << iota // General SQLi/XSS/CMDi/JNDI/SSTI/XXE revealed after (u & 0xFF) cast
	HTTPGhostBitsHexLookup                           // Hex nibble table truncation (charToHex[ch & 0xFF], e.g. %\u4e32\u4e37 -> %27)
	HTTPGhostBitsBCELDeser                           // BCEL ClassLoader ($$BCEL$$) or dangerous Fastjson/Jackson @type/@class/$type cast
	HTTPGhostBitsFilenameExt                         // Tomcat RFC2231Utility / upload extension (.jsp/.php) or ../WEB-INF cast
	HTTPGhostBitsHeaderCRLF                          // CRLF / SMTP header injection via Ghost-Bit 0xXX0D / 0xXX0A
	HTTPGhostBitsNullTrunc                           // Ghost-Bit NUL (0xXX00, e.g. U+4E00 '一' / U+0100) filename/path truncation
	HTTPGhostBitsProximityCluster                    // Contiguous or close-proximity Ghost-Bit syntax/operator cluster
)

// ghostBitsMatch records a verified Ghost Bits narrowing-cast exploit witness.
type ghostBitsMatch struct {
	family      string
	behavior    uint8 // maps to HTTPBehavior when minirehs_regions is active
	flags       uint16
	serialized  SerializedContentFlags
	serialState serializationState
	start       int
	end         int
	chain       string
}

// mayHaveGhostBits checks a complete 256-bit byte-presence mask in O(1) before scanning raw bytes.
// Every single- or double-percent-encoded UTF-8 rune >= U+0100 (%C4..%F4 / %25C4..%25F4) requires
// at least one continuation byte in 0x80..0xBF (high hex nibble 8, 9, A, B, a, or b).
func mayHaveGhostBits(m [4]uint64) bool {
	const unicodeMarker = 1<<('u'-64) | 1<<('U'-64)
	const highNibble = 0xf<<('c'-64) | 0xf<<('C'-64)
	const contDigits = 1<<'8' | 1<<'9'
	const contAlpha = 1<<('a'-64) | 1<<('b'-64) | 1<<('A'-64) | 1<<('B'-64)
	hasCont := m[0]&contDigits != 0 || m[1]&contAlpha != 0
	return m[3]&^uint64(0xf) != 0 ||
		m[0]&(1<<'%') != 0 && (m[1]&unicodeMarker != 0 || m[1]&highNibble != 0 && hasCont) ||
		m[0]&(1<<'&'|1<<'#') == (1<<'&'|1<<'#') ||
		m[1]&(1<<('\\'-64)) != 0 && m[1]&unicodeMarker != 0
}

// needsNarrowing is a proof about a complete wire spelling. It must
// not be used for a private view or a truncated observation.
func needsNarrowing(st *ragel.StreamStats) bool {
	if st.BytesTotal < 4 || st.BytesTotal > 65536 {
		return false
	}
	m := st.RawByteMask
	if !mayHaveGhostBits(m) {
		return false
	}
	// Fast exit for pure-% URL-encoded or JSON \"/\/-escaped ASCII strings already fully normalized by minirehs
	// (allows '&' parameter separators when '#' is absent so '&#' numeric entities cannot exist, and allows
	// \" or \/ in raw when NormByteMask has no remaining '\\' and HexUniEsc == 0).
	if st.HasDecoded && st.BytesTotal <= 8192 && m[3]&^uint64(0xf) == 0 &&
		st.NormByteMask[1]&(uint64(1)<<('\\'-64)) == 0 &&
		m[0]&(uint64(1)<<'&'|uint64(1)<<'#') != (uint64(1)<<'&'|uint64(1)<<'#') &&
		st.NormByteMask[3]&^uint64(0xf) == 0 && st.NormByteMask[0]&(uint64(1)<<'%') == 0 &&
		st.NestedLayers == 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 {
		return false
	}
	// A single complete layer also proves an ordinary percent view
	// when every '%' accounted for exactly one triplet and each
	// triplet became exactly one byte. No %u, nested %, high lead,
	// backslash escape or numeric HTML entity can remain a candidate.
	if st.HasDecoded && st.NestedLayers == 1 && st.BytesTotal <= 8192 &&
		st.URLEncBytes > 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 &&
		(m[2]|m[3]|st.NormByteMask[2]|st.NormByteMask[3]) == 0 &&
		m[1]&(1<<('\\'-64)) == 0 && m[0]&(1<<'&'|1<<'#') != (1<<'&'|1<<'#') &&
		st.NormByteMask[0]&(1<<'%') == 0 {
		if n := int(st.Freq['%']); st.URLEncBytes == 3*n && st.BytesTotal-st.NormLen == 2*n {
			return false
		}
	}
	return true
}

func parseGhostNumericEntity(s []byte) (rune, int, bool) {
	// s starts with "&#"
	limit := min(len(s), 12)
	semi := bytes.IndexByte(s[2:limit], ';')
	if semi <= 0 {
		return 0, 0, false
	}
	body := s[2 : 2+semi]
	var val uint32
	if body[0] == 'x' || body[0] == 'X' {
		if len(body) < 2 || len(body) > 7 {
			return 0, 0, false
		}
		for i := 1; i < len(body); i++ {
			nib, ok := hexNibble(body[i])
			if !ok {
				return 0, 0, false
			}
			val = (val << 4) | uint32(nib)
		}
	} else {
		if len(body) > 7 {
			return 0, 0, false
		}
		for i := 0; i < len(body); i++ {
			if body[i] < '0' || body[i] > '9' {
				return 0, 0, false
			}
			val = val*10 + uint32(body[i]-'0')
		}
	}
	if val == 0 || val > utf8.MaxRune || (val >= 0xd800 && val <= 0xdfff) {
		return 0, 0, false
	}
	return rune(val), 2 + semi + 1, true
}
