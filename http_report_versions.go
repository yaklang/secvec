package secvec

// A report URL can carry a list of brand and version pairs. Only a
// space or slash *inside a name* may be escaped twice. An encoded
// semicolon starts a dotted decimal version, a pipe starts a new pair.
// The enclosing URL walker has already checked every escape boundary.
type reportVersions struct {
	items, dots, digits, name, extra uint8
	version, needLetter, invalid     bool
}

func (v *reportVersions) plain(c byte) {
	if v.invalid {
		return
	}
	if !v.version {
		if v.name >= 48 {
			v.invalid = true
			return
		}
		switch {
		case isASCIIAlphaByte(c):
			v.needLetter = false
		case !v.needLetter && v.name > 0 && (c == ')' || c == '-' || jsonDigit(c)):
		default:
			v.invalid = true
		}
		v.name++
		return
	}
	if jsonDigit(c) && v.digits < 6 {
		v.digits++
	} else if c == '.' && v.digits > 0 && v.dots < 3 {
		v.dots++
		v.digits = 0
	} else {
		v.invalid = true
	}
}

func (v *reportVersions) nested(c byte) {
	if v.version || v.name == 0 || v.needLetter || (c != ' ' && c != '/') || v.extra >= 16 {
		v.invalid = true
		return
	}
	v.extra++
	v.needLetter = true
}

func (v *reportVersions) escape(c byte) {
	switch {
	case !v.version && c == ';' && v.name > 0 && !v.needLetter:
		v.version = true
	case c == '|' && v.ended() && v.items < 7:
		*v = reportVersions{items: v.items + 1, extra: v.extra}
	default:
		v.invalid = true
	}
}

func (v *reportVersions) ended() bool {
	return !v.invalid && v.version && v.digits > 0 && v.dots > 0
}

// All escapes in the URL must belong to this one list. Each pair owns
// a semicolon, each boundary owns a pipe, and an escaped percent counts
// once on the wire even when the second decode also consumes it.
func (v *reportVersions) finish(extra, expected *uint8) {
	if v.extra > 0 && v.items > 0 && v.ended() {
		*extra = v.extra
		*expected = v.extra + 2*v.items + 1
	}
}
