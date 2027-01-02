package secvec

import "github.com/yaklang/minirehs/ragel"

// A single field produces folded spelling, tags and guarded word
// classes. Distances are relative to the end of the key including '='.
// The policy historically permits several distances per class, independent
// of which overlapping key supplied it.
const (
	redirForbidSlug uint16 = 1 << iota
	redirForbidTarget
	redirForbidQuery
)

func compileRedirectTerms(pats []miniMaskACPat) *ragel.CompactFieldPlan {
	s := ragel.CompactFieldSpec{
		Trim: " \t\r\n\v\f", Keep: 16, Count: " ", MaxCount: 2, Reject: "\r\n", Split: '?',
	}
	tag := func(chars string, c uint16) {
		for i := 0; i < len(chars); i++ {
			s.Tags[chars[i]] |= c
		}
	}
	tag(" \t\r\n<>'\"", redirForbidSlug)
	tag(" \r\n<>'\"", redirForbidTarget)
	tag(" \t<>[]()", redirForbidQuery)
	for _, p := range pats {
		t := ragel.ContextTerm{Text: p.lit, Class: 1 << p.bit}
		var back uint64
		switch p.bit {
		case redirBitAuthCue:
			s.Terms = append(s.Terms, t)
			continue
		case redirBitRootInteract:
			t.Right = "/?#&"
			s.Terms = append(s.Terms, t)
			continue
		case redirBitStrongKey:
			back = 1<<12 | 1<<13 | 1<<10 | 1<<11 | 1<<9 | 1<<8 | 1<<5
		case redirBitRKKey:
			back = 1<<9 | 1<<7 | 1<<4 | 1<<5
			t.AfterSplit = true
		case redirBitAnyKey:
			back = 1<<13 | 1<<9 | 1<<7 | 1<<5 | 1<<4 | 1<<3
		case redirBitAmbigKey:
			back = 1<<7 | 1<<5 | 1<<4 | 1<<2
		default:
			continue
		}
		t.Left = "?&;"
		if p.bit == redirBitAnyKey {
			t.Left += "_-"
		}
		tails := [...]string{"//", "/\\", "http:", "https:"}
		if t.AfterSplit {
			tails[2], tails[3] = "http://", "https://"
		}
		for _, tail := range tails {
			t.Text = p.lit + tail
			t.Back = back << len(tail)
			s.Terms = append(s.Terms, t)
		}
	}
	declareReferencePositions(&s, pats)
	p, err := ragel.CompileCompactField(s)
	if err != nil {
		panic(err)
	}
	return p
}

// Keep offsets relative to the compact spelling. A boundary query never
// re-opens the original bytes or spans a second track.
const (
	urlSlash uint32 = 1 << iota
	urlBackslash
	urlQuestion
	urlHash
	urlAt
	urlAngle
	urlSpaceQuote
	urlColon
	urlPercent
	urlDot
	urlTab
	urlWideDot
	urlEqual
	urlStyle
	urlHTTPColon
	urlHTTPSColon
	urlHTTPPair
	urlHTTPSPair
	urlAltSlash
	urlWWW
	urlHexLead
	urlCallback
	urlTrim
	urlNonKey
	urlRoot
)

func declareReferencePositions(s *ragel.CompactFieldSpec, pats []miniMaskACPat) {
	mark := func(chars string, c uint32) {
		for i := 0; i < len(chars); i++ {
			s.Marks[chars[i]] |= c
		}
	}
	mark("/", urlSlash)
	mark("\\", urlBackslash)
	mark("?", urlQuestion)
	mark("#", urlHash)
	mark("@", urlAt)
	mark("<>", urlAngle)
	mark(" \r\n'\"", urlSpaceQuote)
	mark(":", urlColon)
	mark("%", urlPercent)
	mark(".", urlDot)
	mark("\t", urlTab)
	mark("=", urlEqual)
	mark(" \t\r\n", urlTrim)
	var left []byte
	for i := range s.Marks {
		if callbackBoundary[i>>6]&(1<<(i&63)) != 0 {
			left = append(left, byte(i))
			s.Marks[i] |= urlNonKey
		}
	}
	at := func(m uint32, terms ...string) {
		for _, v := range terms {
			s.Terms = append(s.Terms, ragel.ContextTerm{Text: v, Marks: m})
		}
	}
	at(urlWideDot, "。", "．", "｡")
	at(urlStyle, ".gif", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".css", ".woff", ".woff2")
	at(urlHTTPColon, "http:")
	at(urlHTTPSColon, "https:")
	at(urlHTTPPair, "http://")
	at(urlHTTPSPair, "https://")
	at(urlAltSlash, "/\xe3\x80\xb5", "/\xe3\x80\xb1", "/\xe3\x83\xbc", "/\xef\xbc\x8f", "/\xef\xbc\xbc")
	at(urlWWW, "www.")
	at(urlHexLead, "0x")
	for _, p := range pats {
		switch p.bit {
		case redirBitRootInteract:
			t := p.lit[1:]
			s.Terms = append(s.Terms, ragel.ContextTerm{Text: t, Back: 1 << len(t), Marks: urlRoot})
		case redirBitOAST:
			at(urlCallback, p.lit)
		case redirBitCallbackLabel:
			s.Terms = append(s.Terms, ragel.ContextTerm{Text: p.lit, Back: 1 << len(p.lit), Left: string(left), Marks: urlCallback})
		}
	}
}

// Offsets are half-open in the folded track. Only use fixed-width
// literals at the end position corresponding to their declared width.
func redirectSchemeEnd(f *ragel.FieldPositions, begin, end int) int {
	if begin+7 <= end && f.At(begin+6, urlHTTPPair) {
		return begin + 7
	}
	if begin+8 <= end && f.At(begin+7, urlHTTPSPair) {
		return begin + 8
	}
	return -1
}

func qualifiedRedirectHost(f *ragel.FieldPositions, lo, hi int) bool {
	dot := f.Last(lo, hi, urlDot)
	return dot > lo && dot+2 < hi || hi-lo >= 6 && f.First(lo+2, hi, urlWideDot) < hi
}

func cleanRedirectHost(f *ragel.FieldPositions, s []byte, scheme int) bool {
	i := scheme
	if i < 0 {
		if s[0] != '/' || s[1] != '/' {
			return false
		}
		i = 0
	}
	i = f.Skip(i, len(s), urlSlash|urlTab)
	slash := f.First(i, len(s), urlSlash)
	return slash < len(s) && slash-i > 3 && qualifiedRedirectHost(f, f.Last(i, slash, urlAt)+1, slash)
}

func (u *uriRedirTrackState) bareScore(x *ragel.FieldPositions, s []byte, simple, callback bool) int32 {
	end := len(s)
	if end < 6 || end > 384 {
		return 0
	}
	start := 0
	if eq := x.First(0, min(17, end), urlNonKey); eq > 0 && eq < min(17, end) && x.At(eq, urlEqual) {
		start = x.Skip(eq+1, end, urlTrim)
	}
	if end-start < 6 || s[start] != '/' && s[start] != 'h' {
		return 0
	}
	if !simple && (x.First(start, end, urlSpaceQuote) < end || x.Last(start, end, urlAngle) > x.Last(start, end, urlAt)) {
		return 0
	}
	const pair = urlSlash | urlBackslash
	const limit = urlSlash | urlQuestion | urlHash
	if s[start] == '/' {
		if s[start+1] == '/' || s[start+1] == '\\' || s[start+1] == '\t' && s[start+2] == '/' {
			lo := x.Skip(start, end, pair|urlTab)
			hi := x.First(lo, end, urlQuestion|urlHash)
			if at := x.Last(lo, hi, urlAt); at >= lo && at+4 < hi && qualifiedRedirectHost(x, at+1, x.First(at+1, hi, pair)) {
				return 92
			}
			cut := x.First(lo, hi, pair)
			if cut < hi && s[start+1] == '/' && s[start+2] != '/' &&
				x.First(start, end, urlBackslash|urlAt) == end && x.At(hi-1, urlStyle) {
				return 0
			}
			if qualifiedRedirectHost(x, lo, cut) {
				return 92
			}
		}
		if redirectSchemeEnd(x, start+1, end) >= 0 || s[start+1] == '/' && redirectSchemeEnd(x, start+2, end) >= 0 {
			return 92
		}
		if end-start >= 8 && x.At(start+3, urlAltSlash) && qualifiedRedirectHost(x, start+4, x.First(start+4, end, limit)) {
			return 92
		}
		return 0
	}
	if lo := redirectSchemeEnd(x, start, end); lo >= 0 {
		if end-lo >= 5 && x.At(lo, urlSlash|urlTab) {
			host := x.Skip(lo, end, urlSlash|urlTab)
			hi := x.First(host, end, limit)
			if qualifiedRedirectHost(x, x.Last(host, hi, urlAt)+1, hi) {
				return 92
			}
		}
		hi := x.First(lo, end, limit)
		if at := x.Last(lo, hi, urlAt); at > lo+1 && at+3 < hi {
			host := s[at+1]
			numeric := host == '[' || host-'0' <= 9
			decorated := x.First(lo+1, at, urlDot) < at || x.First(lo, at, urlPercent|urlBackslash|urlColon|urlAngle) < at
			if numeric || decorated && qualifiedRedirectHost(x, at+1, hi) {
				return 92
			}
		}
		return 0
	}
	var lo int
	if x.At(start+4, urlHTTPColon) {
		lo = start + 5
	} else if x.At(start+5, urlHTTPSColon) {
		lo = start + 6
	} else {
		return 0
	}
	if lo < end && s[lo] == '\\' {
		return 92
	}
	hi := x.First(lo, end, limit)
	if hi-lo < 6 {
		return 0
	}
	if at := x.Last(lo, hi, urlAt); at > lo+1 && at+3 < hi {
		return 92
	}
	if s[lo] == '[' && s[hi-1] == ']' && x.First(lo, hi, urlColon) < hi || x.At(lo+3, urlWWW) ||
		callback && x.First(lo, hi, urlCallback) < hi || x.At(lo+1, urlHexLead) {
		return 92
	}
	a, b := scoreObfuscatedNumericHost(s[lo:hi])
	if maxF32(a, b) >= 0.90 {
		return 92
	}
	return 0
}
