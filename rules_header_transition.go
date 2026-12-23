package secvec

import (
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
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
	return m[0]&(1<<':') != 0 && (m[0]&(1<<'\n'|1<<'\r'|1<<'\v'|1<<'\f') != 0 || m[3]&(1<<(0xc2&63)|1<<(0xe2&63)) != 0)
}

func headerTransition(b []byte) bool {
	if len(b) < 5 || len(b) > 512 {
		return false
	}
	rest, ok := afterHeaderBreak(b)
	if !ok {
		return false
	}
	name, val, ok := takeOperand(rest, ':')
	if !ok || !headerTransitionName(name) {
		return false
	}
	if len(val) > 0 && val[len(val)-1] == '\n' {
		val = val[:len(val)-1]
		if len(val) > 0 && val[len(val)-1] == '\r' {
			val = val[:len(val)-1]
		}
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

// A literal HTTP or email header list already has legitimate line
// boundaries. A different separator *inside* one header value can
// nevertheless create a new field under a Unicode line reader.
func afterHeaderBreak(b []byte) ([]byte, bool) {
	header := false
	for i := 0; i < len(b) && i <= 128; i++ {
		c := b[i]
		switch {
		case c == '\r' || c == '\n':
			if header {
				return nil, false
			}
			if c == '\r' && i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
			return b[i+1:], true
		case c == '\v' || c == '\f':
			return b[i+1:], true
		case c >= 0x80:
			switch {
			case operandStarts(b[i:], "\u0085"):
				return b[i+2:], true
			case operandStarts(b[i:], "\u2028"), operandStarts(b[i:], "\u2029"):
				return b[i+3:], true
			}
			return nil, false
		case c == ':' && !header:
			if !headerTransitionName(b[:i]) {
				return nil, false
			}
			header = true
		case header:
			if c < ' ' && c != '\t' || c == 127 {
				return nil, false
			}
		case !(sqlNameByte(c) || c == '-' || c == '.' || c == '~' || c == '/' || c == '@' || c == '=' || c == '+' || c == '?'):
			return nil, false
		}
	}
	return nil, false
}

func headerTransitionName(name []byte) bool {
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
		"host", "authorization", "connection", "cookie", "server", "bcc", "cc", "to", "subject",
	} {
		if eqFoldASCII(name, word) {
			return true
		}
	}
	return false
}

func headerTransitionTrack(sc *ragel.Scratch, f *payloadFlagIDs) (ragel.TrackKind, bool) {
	if sc.TrackHasFlag(ragel.TrackRaw, f.headerTransition) {
		return ragel.TrackRaw, true
	}
	return ragel.TrackDecoded, sc.Stats.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, f.headerTransition)
}
