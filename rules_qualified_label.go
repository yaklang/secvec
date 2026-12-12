package secvec

import "github.com/yaklang/minirehs/ragel"

// A localization placeholder consists of a namespace, a qualified key,
// and a matching delimiter. Only a whole token on the raw track can
// explain apparent encoding. Keep the machine dormant until "[%".
type qualifiedLabel struct {
	flag                  ragel.FlagID
	segments, size        int
	double, closing, done bool
}

func (l *qualifiedLabel) Reset() { *l = qualifiedLabel{flag: l.flag} }

func (l *qualifiedLabel) Step(c *ragel.ActionCtx, b byte) bool {
	if l.done || c.MatchStart() >= 256 {
		l.done = false
		return false
	}
	if l.closing {
		l.done = b == ']'
		return l.done
	}
	switch {
	case isASCIIAlphaByte(b) || b == '_' || (l.segments > 0 || l.size > 0) && jsonDigit(b) || b == '-' && l.size > 0:
		l.size++
		return l.size <= 64
	case b == ':' && l.size > 0:
		l.segments++
		l.double, l.size = false, 0
	case b == ':' && l.segments > 1 && !l.double:
		l.double = true
	case b == '%' && l.size > 0 && l.segments >= 2:
		l.closing = true
	default:
		return false
	}
	return true
}

func (l *qualifiedLabel) OnEOF(c *ragel.ActionCtx) {
	if l.done {
		c.SetFlag(l.flag)
	}
}
