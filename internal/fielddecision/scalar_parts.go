package fielddecision

// Part describes one complete word and the classes adjacent to it.
// Offsets are in the selected view. RawStart and RawEnd refer to the
// original field, before any separator transformation.
type Part struct {
	Start, End, RawStart, RawEnd                                          int
	Final, Dot, Tilde, Pipe, ColonAfter                                   bool
	Digits, Digit, Letters, Punctuation, Underscore                       bool
	LeadingZero, Small                                                    bool
	Number                                                                int
	BaseHit, PathHit, AnyHit, Exact                                       bool
	Preview, Header, Carrier, Action, Exec, Blocked, ExtraBlocked, ShortZ bool
	Hex, LettersAF, UUID                                                  bool
	// Section is the one-based position of the first admitted prefix.
	Section int
}

// ScalarParts is local to one field. It stores the first numeric value
// and selected terminal facts, never the original words.
type ScalarParts struct {
	width, dots, firstDot, lastDot, longest, hundreds               int
	firstNumber                                                     int
	joined, listed, tilde, numeric, leadingZero, firstZero          bool
	oneDotOne, letters, digit, reject, section                      bool
	tailNumeric, tailMixed, tailExec, tailBlocked, tailExtra, tailZ bool
	digest, directReject, baseHit, simple                           bool
}

// PartSummary holds predicates that are valid only on field commitment.
type PartSummary struct {
	Complete, PairsOK, WordsOK, Joined, NotLoopback, Plain, Version, ZeroOnly, Reserved, Qualified bool
	WireList, PlainList, PermitEscapes, Cookie, Pipe, Tilde, Colon, Comma                          bool
	ViewWidth                                                                                      int
}

// ScalarRole is a projection of committed request metadata. The
// evaluator cannot request another lookup of the field or its name.
type ScalarRole struct {
	Cookie, Identifier, Path, NumericOrVersion, Destination bool
}

func StartParts(width int) ScalarParts {
	return ScalarParts{width: width, joined: true, listed: true, numeric: true}
}

func (x ScalarParts) Add(a Part) ScalarParts {
	if !x.joined && !x.listed {
		return x
	}
	n := a.End - a.Start
	if n <= 0 || a.Start < 0 || a.RawStart < a.Start || a.RawEnd-a.RawStart != n || a.RawEnd > x.width {
		x.joined, x.listed = false, false
		return x
	}
	if x.listed && (a.AnyHit || a.ColonAfter && !a.Digits && !a.Underscore ||
		a.Pipe && n <= 10 && a.Action || a.Dot && (a.Exec || a.Blocked || a.ExtraBlocked || !a.Digits && n <= 2)) {
		x.listed = false
	}
	if a.RawStart != a.Start {
		x.joined = false
	}
	if a.Start == 0 {
		x.firstZero = n > 1 && a.LeadingZero
		x.firstNumber = a.Number
	} else if x.joined {
		switch {
		case a.Dot:
			if x.dots == 0 {
				x.firstDot = a.Start - 1
				x.oneDotOne = x.firstDot == 1 && x.firstNumber == 1 && n == 1 && a.Small && a.Number == 1
			}
			x.dots++
			x.lastDot = a.Start - 1
			x.tailNumeric = a.Digits
			x.tailMixed = a.Digit || a.Punctuation
			x.tailExec, x.tailBlocked, x.tailExtra, x.tailZ = a.Exec, a.Blocked, a.ExtraBlocked, a.ShortZ
		case a.Tilde:
			x.tilde, x.tailNumeric, x.tailMixed, x.numeric = true, false, true, false
			// A tilde after the last dot is part of that suffix. None of
			// the exact extension productions contain a tilde.
			x.tailExec, x.tailBlocked, x.tailExtra, x.tailZ = false, false, false, false
		default:
			x.joined = false
		}
	}
	x.letters = x.letters || a.Letters
	x.digit = x.digit || a.Digit
	x.longest = max(x.longest, n)
	// In these productions every word byte belongs to the token
	// alphabet and no intervening separator does. Ten token bytes are
	// required, with two more bytes of field or word lookahead.
	hasSection := a.Section > 0 && n-a.Section+1 >= 10
	x.section = x.section || hasSection && x.width-a.RawStart-a.Section+1 >= 12
	if a.Digits {
		x.leadingZero = x.leadingZero || n > 1 && a.LeadingZero
		if (!a.Final || a.Start > 0) && a.Small && a.Number == 254 {
			x.joined, x.listed = false, false
		}
		if !a.Final && a.Small && a.Number == 100 {
			x.hundreds++
			if x.hundreds >= 2 {
				x.joined = false
			}
		} else {
			x.hundreds = 0
		}
		return x
	}
	x.hundreds = 0
	x.numeric = false
	if a.Preview {
		x.joined, x.listed = false, false
		return x
	}
	digest := !a.Header && (n == 36 && a.UUID || (n == 32 || n == 40 || n == 64) && a.Hex && !a.LettersAF)
	carrier := a.Carrier && n >= 3
	if a.Final && a.Start == 0 {
		x.digest, x.simple, x.baseHit = digest, a.Exact, a.BaseHit
		x.directReject = carrier || n >= 3 && n <= 10 && a.Action
		return x
	}
	if !digest {
		if carrier || hasSection && n-a.Section+1 >= 12 {
			x.joined, x.listed = false, false
			return x
		}
		x.reject = x.reject || a.BaseHit || a.PathHit
	}
	return x
}

func (x ScalarParts) Candidates(f PartSummary) (joined, listed bool) {
	if !f.Complete || !f.PairsOK || !f.WordsOK || x.width <= 0 || f.ViewWidth > x.width {
		return false, false
	}
	joined = x.joined && f.Joined && f.NotLoopback && f.ViewWidth == x.width
	listed = x.listed && f.WireList && (f.PermitEscapes || f.PlainList) &&
		(f.Cookie || !f.Pipe && !f.Tilde && (!f.Colon || f.Comma)) &&
		(f.Pipe || f.Colon || f.Comma) && f.ViewWidth >= 3 && (!f.Plain || !x.section)
	return joined, listed
}

func ReservedOctet(v int) bool {
	return v == 0 || v == 10 || v == 100 || v == 127 || v == 169 || v == 172 || v == 192 || v >= 224
}

func (x ScalarParts) singleDot(f PartSummary, dest bool) bool {
	if x.dots != 1 || x.tilde || !x.numeric || x.firstZero {
		return false
	}
	if x.firstDot >= 4 || x.width-x.firstDot-1 >= 9 || x.firstNumber > 255 {
		return true
	}
	if x.firstNumber == 0 {
		return !f.ZeroOnly && !dest
	}
	return !ReservedOctet(x.firstNumber) && !dest
}

func (x ScalarParts) version(f PartSummary, dest bool) bool {
	if x.tilde || x.dots < 1 || x.dots > 3 || x.longest > 8 || x.width < 4 {
		return false
	}
	if f.Version {
		return true
	}
	if !x.numeric || x.leadingZero {
		return false
	}
	switch x.dots {
	case 2:
		return !dest
	case 3:
		return x.longest >= 4 || !ReservedOctet(x.firstNumber) && !dest
	}
	return false
}

func (x ScalarParts) Joined(f PartSummary, role ScalarRole) (ScalarKind, bool) {
	ok, _ := x.Candidates(f)
	if !ok {
		return 0, false
	}
	general := role.Cookie && !role.Identifier || role.Identifier && !role.Path
	if x.tilde && (!role.Cookie || role.Identifier) || x.dots > 0 && !general && !role.NumericOrVersion {
		return 0, false
	}
	n := x.width
	if x.dots == 0 && !x.tilde {
		switch {
		case x.numeric:
			if x.firstZero {
				return 0, false
			}
			return ScalarNumber, true
		case !x.letters:
			if x.digit {
				return ScalarDotted, true
			}
			return 0, false
		case x.digest:
			return ScalarHex, true
		case x.directReject || x.section || x.baseHit && !(n >= 3 && n <= 48 && x.simple):
			return 0, false
		}
		return ScalarIdentifier, true
	}
	if x.section {
		return 0, false
	}
	if !x.tilde && n >= 4 && n <= 48 && f.Qualified {
		return ScalarDotted, true
	}
	reject := x.reject
	if x.dots > 0 && !x.numeric && !role.Cookie && !role.Identifier {
		if f.Reserved && role.Destination {
			return 0, false
		}
		reject = true
	}
	float := x.singleDot(f, role.Destination)
	version := x.version(f, role.Destination)
	if !general {
		if float || version {
			if !reject {
				return ScalarDotted, true
			}
		} else if x.tilde || x.numeric || !x.letters || x.dots < 1 || n < 5 || role.Destination {
			return 0, false
		}
	}
	if !x.letters {
		if !x.numeric || x.tilde {
			return 0, false
		}
		if float {
			return ScalarDotted, true
		}
		if x.leadingZero {
			return 0, false
		}
		if version || x.dots >= 4 || x.dots == 3 && x.longest >= 4 || x.dots == 2 && x.longest >= 6 ||
			x.dots == 1 && (x.firstDot >= 4 || x.longest >= 9) || n >= 16 && x.dots >= 2 && x.oneDotOne {
			return ScalarDotted, true
		}
		return 0, false
	}
	if version {
		return ScalarDotted, true
	}
	if x.dots > 0 {
		if x.tailExec {
			return 0, false
		}
		k := n - x.lastDot - 1
		if role.Identifier {
			if !x.tailNumeric && !(k >= 3 && !x.tailBlocked || k >= 2 && x.tailMixed) {
				return 0, false
			}
		} else {
			if !x.tailNumeric && k < 8 && !(k >= 3 && !x.tailBlocked && !x.tailExtra) &&
				!(x.tailMixed && k >= 2 && !(k == 2 && x.tailZ)) {
				return 0, false
			}
			if !x.tailNumeric && !x.tailMixed && k >= 3 && k < 5 {
				reject = true
			}
		}
	}
	if reject {
		return 0, false
	}
	return ScalarDotted, true
}
